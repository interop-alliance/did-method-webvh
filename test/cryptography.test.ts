import { beforeAll, describe, expect, test, vi } from 'vitest';
import {
  assertValidNextKeyHashes,
  documentStateIsValid,
  hashChainIsValid,
  newKeysAreInNextKeys,
  scidIsFromHash,
} from '../src/assertions.js';
import {
  AbstractCrypto,
  createDataIntegrityProofTemplate,
  createDocumentSigner,
  signDataIntegrityProof,
} from '../src/cryptography.js';
import type {
  DataIntegrityProofTemplate,
  DIDLogEntry,
  SignerOptions,
  SigningInput,
  SigningOutput,
  Verifier,
} from '../src/interfaces.js';
import { createDID } from '../src/method.js';
import { applyEntryToMeta } from '../src/method_versions/method.v1.0.meta.js';
import { createHash, deriveHash, deriveNextKeyHash } from '../src/utils/crypto.js';
import {
  createMultihash,
  encodeBase58Btc,
  MultibaseEncoding,
  MultihashAlgorithm,
  multibaseEncode,
} from '../src/utils/multiformats.js';
import { resolveVM } from '../src/vm-resolver.js';
import { countVerifiedWitnessApprovals, createWitnessProof } from '../src/witness.js';
import {
  asPublicVerificationMethods,
  createTestSigner,
  generateTestVerificationMethod,
  TestCryptoImplementation,
} from './utils.js';

// Mock crypto implementation for testing
class MockCryptoImplementation extends AbstractCrypto implements Verifier {
  private mockSignature = new Uint8Array([1, 2, 3, 4]);
  private shouldVerifySucceed: boolean;

  constructor(options: SignerOptions, shouldVerifySucceed: boolean = true) {
    super(options);
    this.shouldVerifySucceed = shouldVerifySucceed;
  }

  async sign(input: SigningInput): Promise<SigningOutput> {
    return { proofValue: multibaseEncode(this.mockSignature, MultibaseEncoding.BASE58_BTC) };
  }

  async verify(signature: Uint8Array, message: Uint8Array, publicKey: Uint8Array): Promise<boolean> {
    return this.shouldVerifySucceed;
  }
}

describe('Injectable Cryptography Tests', () => {
  let mockImplementation: MockCryptoImplementation;
  let failingMockImplementation: MockCryptoImplementation;
  let testDoc: { id: string; name: string };
  let testProof: DataIntegrityProofTemplate;
  const updateKey = 'z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK';

  beforeAll(() => {
    // Create a mock implementation that succeeds verification
    mockImplementation = new MockCryptoImplementation({
      verificationMethod: {
        id: 'did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK#z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK',
        type: 'Multikey',
        publicKeyMultibase: updateKey,
      },
    });

    // Create a mock implementation that fails verification
    failingMockImplementation = new MockCryptoImplementation(
      {
        verificationMethod: {
          id: 'did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK#z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK',
          type: 'Multikey',
          publicKeyMultibase: updateKey,
        },
      },
      false
    );

    // Create a test document
    testDoc = {
      id: 'did:example:123',
      name: 'Test Document',
    };

    // Create a test proof
    testProof = {
      type: 'DataIntegrityProof',
      cryptosuite: 'eddsa-jcs-2022',
      verificationMethod:
        'did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK#z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK',
      created: '2024-03-06T00:00:00Z',
      proofPurpose: 'assertionMethod',
    };
  });

  test('Sign document with custom implementation', async () => {
    const documentSigner = createDocumentSigner(mockImplementation, mockImplementation.getVerificationMethodId());
    const signedDoc = await documentSigner(testDoc);

    expect(signedDoc).toBeDefined();
    expect(signedDoc.proof).toBeDefined();
    expect(signedDoc.proof.proofValue).toBeDefined();
  });

  test('controller and witness signing preserve the same generic proof shape', async () => {
    const created = '2024-03-06T00:00:00Z';
    const verificationMethod = mockImplementation.getVerificationMethodId();
    const controllerTemplate = createDataIntegrityProofTemplate({
      verificationMethod,
      created,
      proofPurpose: 'assertionMethod',
    });

    const controllerProof = await signDataIntegrityProof(
      {
        versionId: '1-test',
        versionTime: created,
        parameters: {},
        state: testDoc,
      },
      controllerTemplate,
      mockImplementation
    );

    const witnessProof = await createWitnessProof(
      async (document, proofTemplate) => {
        const proof = await signDataIntegrityProof(document, proofTemplate!, mockImplementation);
        return { proof };
      },
      '1-test',
      verificationMethod,
      created
    );

    expect(Object.keys(controllerProof).sort()).toEqual(Object.keys(witnessProof).sort());
    expect(controllerProof).toMatchObject({
      type: 'DataIntegrityProof',
      cryptosuite: 'eddsa-jcs-2022',
      verificationMethod,
      created,
      proofPurpose: 'assertionMethod',
    });
    expect(witnessProof).toMatchObject({
      type: 'DataIntegrityProof',
      cryptosuite: 'eddsa-jcs-2022',
      verificationMethod,
      created,
      proofPurpose: 'assertionMethod',
    });
  });

  test('Verify document with successful implementation', async () => {
    const signedDoc: DIDLogEntry = {
      versionId: '1-test',
      versionTime: '2024-03-06T00:00:00Z',
      parameters: {},
      state: testDoc,
      proof: [
        {
          ...testProof,
          proofValue: 'z4PJ7iFV3syhMEHAfwQJuSqyGCHzTH5kJqAGCKnXyyb7vGCmqzpbCHMjK4SfgGkFrXjzWtGmMmPqXEEZYDvbpjTQH',
        },
      ],
    };

    const result = await documentStateIsValid(signedDoc, {
      updateKeys: [updateKey],
      verifier: mockImplementation,
      resolveVM,
    });

    expect(result).toBe(true);
  });

  test('Verify document with failing implementation', async () => {
    const signedDoc: DIDLogEntry = {
      versionId: '1-test',
      versionTime: '2024-03-06T00:00:00Z',
      parameters: {},
      state: testDoc,
      proof: [
        {
          ...testProof,
          proofValue: 'z4PJ7iFV3syhMEHAfwQJuSqyGCHzTH5kJqAGCKnXyyb7vGCmqzpbCHMjK4SfgGkFrXjzWtGmMmPqXEEZYDvbpjTQH',
        },
      ],
    };

    await expect(
      documentStateIsValid(signedDoc, { updateKeys: [updateKey], verifier: failingMockImplementation, resolveVM })
    ).rejects.toThrow('Proof 0 failed verification');
  });

  test('Count verified witness approvals with successful implementation', async () => {
    const logEntry = {
      versionId: 'test-version',
      versionTime: '2024-03-06T00:00:00Z',
      parameters: {},
      state: testDoc,
    };

    const witnessProofs = [
      {
        versionId: 'test-version',
        proof: [
          {
            ...testProof,
            proofValue: 'z4PJ7iFV3syhMEHAfwQJuSqyGCHzTH5kJqAGCKnXyyb7vGCmqzpbCHMjK4SfgGkFrXjzWtGmMmPqXEEZYDvbpjTQH',
          },
        ],
      },
    ];

    const witness = {
      threshold: 1,
      witnesses: [
        {
          id: 'did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK',
        },
      ],
    };

    const approvals = await countVerifiedWitnessApprovals(witnessProofs, witness, {
      verifier: mockImplementation,
      resolveVM,
    });
    expect(approvals).toBe(1);
  });

  test('Count verified witness approvals logs and skips invalid proofs', async () => {
    const logEntry = {
      versionId: 'test-version',
      versionTime: '2024-03-06T00:00:00Z',
      parameters: {},
      state: testDoc,
    };

    const witnessProofs = [
      {
        versionId: 'test-version',
        proof: [
          {
            ...testProof,
            proofValue: 'z4PJ7iFV3syhMEHAfwQJuSqyGCHzTH5kJqAGCKnXyyb7vGCmqzpbCHMjK4SfgGkFrXjzWtGmMmPqXEEZYDvbpjTQH',
          },
        ],
      },
    ];

    const witness = {
      threshold: 1,
      witnesses: [
        {
          id: 'did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK',
        },
      ],
    };

    const approvals = await countVerifiedWitnessApprovals(witnessProofs, witness, {
      verifier: failingMockImplementation,
      resolveVM,
    });
    expect(approvals).toBe(0);
  });

  test('Require verifier implementation', async () => {
    const signedDoc: DIDLogEntry = {
      versionId: '1-test',
      versionTime: '2024-03-06T00:00:00Z',
      parameters: {},
      state: testDoc,
      proof: [
        {
          ...testProof,
          proofValue: 'z4PJ7iFV3syhMEHAfwQJuSqyGCHzTH5kJqAGCKnXyyb7vGCmqzpbCHMjK4SfgGkFrXjzWtGmMmPqXEEZYDvbpjTQH',
        },
      ],
    };

    await expect(
      documentStateIsValid(signedDoc, { updateKeys: [mockImplementation.getVerificationMethodId()], resolveVM })
    ).rejects.toThrow('Verifier implementation is required');
  });

  test('Require verifier implementation for witness proofs', async () => {
    const logEntry = {
      versionId: 'test-version',
      versionTime: '2024-03-06T00:00:00Z',
      parameters: {},
      state: testDoc,
    };

    const witnessProofs = [
      {
        versionId: 'test-version',
        proof: [
          {
            ...testProof,
            proofValue: 'z4PJ7iFV3syhMEHAfwQJuSqyGCHzTH5kJqAGCKnXyyb7vGCmqzpbCHMjK4SfgGkFrXjzWtGmMmPqXEEZYDvbpjTQH',
          },
        ],
      },
    ];

    const witness = {
      threshold: 1,
      witnesses: [
        {
          id: 'did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK',
        },
      ],
    };

    await expect(countVerifiedWitnessApprovals(witnessProofs, witness, { resolveVM })).rejects.toThrow(
      'Verifier implementation is required'
    );
  });
});

describe('Assertion Guards', () => {
  const updateKey = 'z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK';
  const proofValue = 'z4PJ7iFV3syhMEHAfwQJuSqyGCHzTH5kJqAGCKnXyyb7vGCmqzpbCHMjK4SfgGkFrXjzWtGmMmPqXEEZYDvbpjTQH';

  const makeDoc = (proofOverride: Record<string, unknown> | Record<string, unknown>[] | null): DIDLogEntry => ({
    versionId: '1-test',
    versionTime: '2024-03-06T00:00:00Z',
    parameters: {},
    state: { id: 'did:example:123' },
    proof: proofOverride as unknown as DIDLogEntry['proof'],
  });

  const baseProof = {
    type: 'DataIntegrityProof',
    cryptosuite: 'eddsa-jcs-2022',
    verificationMethod: `did:key:${updateKey}#${updateKey}`,
    created: '2024-03-06T00:00:00Z',
    proofPurpose: 'assertionMethod',
    proofValue,
  };

  const verifier = new MockCryptoImplementation(
    {
      verificationMethod: {
        id: `did:key:${updateKey}#${updateKey}`,
        type: 'Multikey',
        publicKeyMultibase: updateKey,
      },
    },
    true
  );

  test('throws when proof is missing', async () => {
    await expect(documentStateIsValid(makeDoc(null), { updateKeys: [updateKey], verifier, resolveVM })).rejects.toThrow(
      'Missing proof in DID log entry'
    );
  });

  test('throws when proof array is empty', async () => {
    await expect(documentStateIsValid(makeDoc([]), { updateKeys: [updateKey], verifier, resolveVM })).rejects.toThrow(
      'Missing proof in DID log entry'
    );
  });

  test('normalizes non-array proof into array and verifies', async () => {
    const doc = makeDoc(baseProof);
    await expect(documentStateIsValid(doc, { updateKeys: [updateKey], verifier, resolveVM })).resolves.toBe(true);
  });

  test('throws on unknown proof type', async () => {
    await expect(
      documentStateIsValid(makeDoc({ ...baseProof, type: 'UnknownProofType' }), {
        updateKeys: [updateKey],
        verifier,
        resolveVM,
      })
    ).rejects.toThrow('Unknown proof type UnknownProofType');
  });

  test('throws on invalid proof purpose', async () => {
    await expect(
      documentStateIsValid(makeDoc({ ...baseProof, proofPurpose: 'authentication' }), {
        updateKeys: [updateKey],
        verifier,
        resolveVM,
      })
    ).rejects.toThrow("Invalid proof purpose 'authentication'");
  });

  test('throws on invalid cryptosuite', async () => {
    await expect(
      documentStateIsValid(makeDoc({ ...baseProof, cryptosuite: 'wrong-suite' }), {
        updateKeys: [updateKey],
        verifier,
        resolveVM,
      })
    ).rejects.toThrow('Unknown cryptosuite wrong-suite');
  });

  test('throws when verification method cannot be resolved', async () => {
    await expect(
      documentStateIsValid(makeDoc(baseProof), { updateKeys: [updateKey], verifier, resolveVM: async () => null })
    ).rejects.toThrow(`Verification Method did:key:${updateKey}#${updateKey} not found`);
  });

  test('throws when resolved multikey does not use ed25519 header', async () => {
    const badHeaderBytes = new Uint8Array([0x00, 0x00, 0x00, 0x00]);
    const resolveBadHeader = async () => ({
      publicKeyMultibase: multibaseEncode(badHeaderBytes, MultibaseEncoding.BASE58_BTC),
    });

    await expect(
      documentStateIsValid(makeDoc(baseProof), { updateKeys: [updateKey], verifier, resolveVM: resolveBadHeader })
    ).rejects.toThrow('Unsupported multikey codec');
  });

  test('hashChainIsValid returns true and false for matching and mismatching hashes', () => {
    expect(hashChainIsValid('abc', 'abc')).toBe(true);
    expect(hashChainIsValid('abc', 'def')).toBe(false);
  });

  test('newKeysAreInNextKeys skips validation when previous next-key list is empty', async () => {
    await expect(newKeysAreInNextKeys([updateKey], [])).resolves.toBeUndefined();
  });

  test('newKeysAreInNextKeys throws when update key hash is not pre-committed', async () => {
    const unrelatedHash = await deriveNextKeyHash('z6Mkp6hULXj3f4P7vLQxqqQF6q2SCMXt9vEmx5R6M1sQ8YvY');
    await expect(newKeysAreInNextKeys([updateKey], [unrelatedHash])).rejects.toThrow('Invalid update key');
  });

  test('deriveNextKeyHash normalizes supported update key forms', async () => {
    const bareHash = await deriveNextKeyHash(updateKey);
    expect(bareHash).toBe(encodeBase58Btc(createMultihash(await createHash(updateKey), MultihashAlgorithm.SHA2_256)));
    await expect(deriveNextKeyHash(`did:key:${updateKey}`)).resolves.toBe(bareHash);
    await expect(deriveNextKeyHash(`did:key:${updateKey}#${updateKey}`)).resolves.toBe(bareHash);
  });

  test('deriveNextKeyHash rejects a 32-byte X25519 public key', async () => {
    const multikey = multibaseEncode(new Uint8Array([0xec, 0x01, ...new Uint8Array(32)]), MultibaseEncoding.BASE58_BTC);

    await expect(deriveNextKeyHash(multikey)).rejects.toThrow(
      'Invalid next key: Unsupported key type for a proof: multicodec 0xec'
    );
  });

  test('deriveNextKeyHash rejects Ed25519 public key material of the wrong length', async () => {
    for (const keyLength of [0, 31, 33]) {
      const multikey = multibaseEncode(
        new Uint8Array([0xed, 0x01, ...new Uint8Array(keyLength)]),
        MultibaseEncoding.BASE58_BTC
      );

      for (const input of [multikey, `did:key:${multikey}`, `did:key:${multikey}#${multikey}`]) {
        await expect(deriveNextKeyHash(input)).rejects.toThrow('Invalid next key: ');
      }
    }
  });

  test('assertValidNextKeyHashes rejects did:key and multikey values', async () => {
    const nextKeyHash = await deriveNextKeyHash(updateKey);

    expect(assertValidNextKeyHashes([nextKeyHash])).toEqual([nextKeyHash]);
    expect(() => assertValidNextKeyHashes([`did:key:${updateKey}`])).toThrow(
      'must be a derived pre-rotation key hash, not a did:key'
    );
    expect(() => assertValidNextKeyHashes([updateKey])).toThrow(
      'must be a derived pre-rotation key hash, not an Ed25519 multikey'
    );
    expect(() => assertValidNextKeyHashes(['zInjectedHash'])).toThrow('must be a base58btc-encoded SHA-256 multihash');
    expect(() => assertValidNextKeyHashes('not-an-array')).toThrow('must be an array');
  });

  test('applyEntryToMeta rejects log entries whose nextKeyHashes are not derived hashes', async () => {
    const entry = (parameters: DIDLogEntry['parameters']): DIDLogEntry => ({ ...makeDoc(null), parameters });
    const genesis = entry({ scid: 'QmTest', updateKeys: [updateKey], nextKeyHashes: [updateKey] });
    expect(() => applyEntryToMeta(genesis)).toThrow('not an Ed25519 multikey');

    const meta = applyEntryToMeta(entry({ scid: 'QmTest', updateKeys: [updateKey] }));
    expect(() => applyEntryToMeta(entry({ nextKeyHashes: [`did:key:${updateKey}`] }), meta)).toThrow('not a did:key');
  });

  test('scidIsFromHash throws for invalid SCID format', async () => {
    await expect(scidIsFromHash('not-base58-scid', 'test-hash')).rejects.toThrow('Invalid SCID format');
  });

  test('scidIsFromHash throws when SCID uses unsupported algorithm', async () => {
    const digest = new Uint8Array(48);
    digest.fill(1);
    const scidWithSha384 = encodeBase58Btc(createMultihash(digest, MultihashAlgorithm.SHA2_384));

    await expect(scidIsFromHash(scidWithSha384, 'test-hash')).rejects.toThrow(
      'SCID multihash algorithm must be SHA-256'
    );
  });

  test('scidIsFromHash returns true for matching SHA-256 SCID and hash', async () => {
    const digest = new Uint8Array(32);
    digest.fill(7);
    const hash = encodeBase58Btc(createMultihash(digest, MultihashAlgorithm.SHA2_256));

    await expect(scidIsFromHash(hash, hash)).resolves.toBe(true);
  });
});

describe('Crypto Helpers', () => {
  test('createDataIntegrityProofTemplate includes optional id and compulsory fields', () => {
    const template = createDataIntegrityProofTemplate({
      verificationMethod: 'did:key:zTest#zTest',
      id: '#proof-1',
      created: '2024-01-01T00:00:00Z',
      proofPurpose: 'authentication',
    });

    expect(template).toMatchObject({
      id: '#proof-1',
      type: 'DataIntegrityProof',
      cryptosuite: 'eddsa-jcs-2022',
      verificationMethod: 'did:key:zTest#zTest',
      created: '2024-01-01T00:00:00Z',
      proofPurpose: 'authentication',
    });
  });

  test('createDataIntegrityProofTemplate omits id and applies default proof purpose', () => {
    const template = createDataIntegrityProofTemplate({ verificationMethod: 'did:key:zTest#zTest' });

    expect(template.id).toBeUndefined();
    expect(template.proofPurpose).toBe('assertionMethod');
    expect(typeof template.created).toBe('string');
  });

  test('signDataIntegrityProof throws when verificationMethod is missing after sanitization', async () => {
    const badTemplate = {
      type: 'DataIntegrityProof',
      cryptosuite: 'eddsa-jcs-2022',
      verificationMethod: undefined,
      created: '2024-01-01T00:00:00Z',
      proofPurpose: 'assertionMethod',
    } as unknown as DataIntegrityProofTemplate;

    await expect(signDataIntegrityProof({ id: 'doc' }, badTemplate, new MockCryptoImplementation({}))).rejects.toThrow(
      'Data Integrity proof is missing verificationMethod'
    );
  });

  test('signDataIntegrityProof throws when proofValue is missing after sanitization', async () => {
    const template = createDataIntegrityProofTemplate({ verificationMethod: 'did:key:zTest#zTest' });
    const signer = {
      sign: async () => ({ proofValue: undefined as unknown as string }),
      getVerificationMethodId: () => 'did:key:zTest#zTest',
    };

    await expect(signDataIntegrityProof({ id: 'doc' }, template, signer)).rejects.toThrow(
      'Data Integrity proof is missing proofValue'
    );
  });

  test('signDataIntegrityProof omits id when the template has none', async () => {
    const template = createDataIntegrityProofTemplate({ verificationMethod: 'did:key:zTest#zTest' });

    const proof = await signDataIntegrityProof({ id: 'doc' }, template, {
      sign: async () => ({ proofValue: 'zProofValue' }),
      getVerificationMethodId: () => 'did:key:zTest#zTest',
    });

    expect(Object.hasOwn(proof, 'id')).toBe(false);
    expect(Object.keys(proof)).toEqual([
      'type',
      'cryptosuite',
      'verificationMethod',
      'created',
      'proofValue',
      'proofPurpose',
    ]);
  });

  test('signDataIntegrityProof keeps the id supplied by the template', async () => {
    const template = createDataIntegrityProofTemplate({ verificationMethod: 'did:key:zTest#zTest', id: '#proof-1' });

    const proof = await signDataIntegrityProof({ id: 'doc' }, template, {
      sign: async () => ({ proofValue: 'zProofValue' }),
      getVerificationMethodId: () => 'did:key:zTest#zTest',
    });

    expect(Object.hasOwn(proof, 'id')).toBe(true);
    expect(proof.id).toBe('#proof-1');
    expect(Object.keys(proof)[0]).toBe('id');
  });

  test('createDID log entry proofs have no undefined id key and survive a JSON round trip', async () => {
    const authKey = await generateTestVerificationMethod();
    const { log } = await createDID({
      address: 'example.com',
      signer: createTestSigner(authKey),
      updateKeys: [authKey.publicKeyMultibase!],
      verificationMethods: asPublicVerificationMethods(authKey),
      verifier: new TestCryptoImplementation({ verificationMethod: authKey }),
    });

    const proof = log[0].proof![0];
    expect(Object.hasOwn(proof, 'id')).toBe(false);
    expect(proof).toStrictEqual(JSON.parse(JSON.stringify(proof)));
  });

  test('signDataIntegrityProof passes template fields through unchanged', async () => {
    const sparseTemplate = {
      type: undefined,
      cryptosuite: undefined,
      verificationMethod: 'did:key:zTemplate#zTemplate',
      created: undefined,
      proofPurpose: undefined,
    } as unknown as DataIntegrityProofTemplate;

    const proof = await signDataIntegrityProof({ id: 'doc' }, sparseTemplate, {
      sign: async () => ({ proofValue: 'zProofValue' }),
      getVerificationMethodId: () => 'did:key:zTemplate#zTemplate',
    });

    expect(proof.type).toBeUndefined();
    expect(proof.cryptosuite).toBeUndefined();
    expect(proof.created).toBeUndefined();
    expect(proof.proofPurpose).toBeUndefined();
    expect(proof.verificationMethod).toBe('did:key:zTemplate#zTemplate');
    expect(proof.proofValue).toBe('zProofValue');
  });

  test('getVerificationMethodId throws when verification method is not configured', () => {
    const crypto = new MockCryptoImplementation({}, true);
    expect(() => crypto.getVerificationMethodId()).toThrow('Verification method not set');
  });

  test('getVerificationMethodId returns dynamic id when useStaticId is false', () => {
    const crypto = new MockCryptoImplementation(
      {
        verificationMethod: {
          id: 'did:key:zDynamic#zDynamic',
          type: 'Multikey',
          publicKeyMultibase: 'zDynamic',
        },
        useStaticId: false,
      },
      true
    );

    expect(crypto.getVerificationMethodId()).toBe('did:key:zDynamic#zDynamic');
  });

  test('getVerificationMethodId returns empty string when dynamic id missing', () => {
    const crypto = new MockCryptoImplementation(
      {
        verificationMethod: {
          type: 'Multikey',
          publicKeyMultibase: 'zNoId',
        },
        useStaticId: false,
      },
      true
    );

    expect(crypto.getVerificationMethodId()).toBe('');
  });

  test('createHash produces the SHA-256 digest for known vectors', async () => {
    const abc = await createHash('abc');
    const abcHex = Array.from(abc)
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');

    expect(abc).toHaveLength(32);
    expect(abcHex).toBe('ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
  });

  test('deriveHash rejects circular input', async () => {
    const circular: Record<string, unknown> = {};
    circular.self = circular;

    await expect(deriveHash(circular)).rejects.toThrow();
  });

  test('deriveHash accepts a shared reference reached from two places', async () => {
    // An acyclic graph, not a cycle: a signed zcap whose proof carries the
    // same `@context` array instance as the document has this shape, and it
    // must hash as its JSON round trip does.
    const context = ['https://w3id.org/zcap/v1'];
    const shared = { '@context': context, proof: { '@context': context } };

    const sharedHash = await deriveHash(shared);
    const roundTripped = await deriveHash(JSON.parse(JSON.stringify(shared)));

    expect(sharedHash).toBe(roundTripped);
  });

  test('deriveHash rejects a cycle reached through an array', async () => {
    const branch: unknown[] = [];
    branch.push({ branch });

    await expect(deriveHash({ branch })).rejects.toThrow(/circular/);
  });

  test('deriveHash succeeds when cache-key stringify fails once (defensive branch)', async () => {
    const originalStringify = JSON.stringify;
    let firstCall = true;

    const stringifySpy = vi.spyOn(JSON, 'stringify').mockImplementation((...args) => {
      if (firstCall) {
        firstCall = false;
        throw new TypeError('synthetic stringify failure');
      }

      return originalStringify(...(args as Parameters<typeof JSON.stringify>));
    });

    try {
      await expect(deriveHash({ a: 1, b: 'x' })).resolves.toMatch(/^[1-9A-HJ-NP-Za-km-z]+$/);
    } finally {
      stringifySpy.mockRestore();
    }
  });

  test('createDocumentSigner wraps non-Error throws with document-signing message', async () => {
    const signer = {
      sign: async () => {
        throw 'synthetic failure';
      },
      getVerificationMethodId: () => 'did:key:zTest#zTest',
    };

    const signerFn = createDocumentSigner(signer, 'did:key:zTest#zTest');
    await expect(signerFn({ id: 'doc' })).rejects.toThrow('Document signing failure: synthetic failure');
  });
});
