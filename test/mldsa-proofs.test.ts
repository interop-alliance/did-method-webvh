import { generate } from '@interop/mldsa-multikey';
import { createVerifyCryptosuite as createMldsa44 } from '@interop/mldsa-signature/mldsa44-jcs-2024';
import { createVerifyCryptosuite as createMldsa65 } from '@interop/mldsa-signature/mldsa65-jcs-2024';
import { createVerifyCryptosuite as createMldsa87 } from '@interop/mldsa-signature/mldsa87-jcs-2024';
import { sha256, sha384, sha512 } from '@noble/hashes/sha2.js';
import * as ed25519 from '@stablelib/ed25519';
import { describe, expect, test, vi } from 'vitest';
import {
  createDataIntegrityProofTemplate,
  createDocumentSigner,
  createSigningInput,
  prepareDataForSigning,
  signerFromDidKeySigner,
} from '../src/cryptography.js';
import type { DataIntegrityProofTemplate, DIDLog, KeyAlgorithm, Verifier } from '../src/interfaces.js';
import { createDID, resolveDIDFromLog, updateDID } from '../src/method.js';
import { canonicalizeStrict } from '../src/utils/canonicalize.js';
import { deriveNextKeyHash } from '../src/utils/crypto.js';
import { MultibaseEncoding, multibaseEncode } from '../src/utils/multiformats.js';
import { defaultWebvhLogVerifier } from '../src/verifier.js';
import * as vh from '../src/vh.js';
import { createWitnessProof } from '../src/witness.js';
import { signWitnessProofEntry } from '../src/witness-signing.js';
import {
  appendEntry,
  buildGenesis,
  createDIDWithKey,
  createEd25519Key,
  createMldsaKey,
  type TestKey,
  V1_0,
  V1_1,
} from './mldsa-helpers.js';
import { createTestVerifier, generateTestVerificationMethod, nextSecond } from './utils.js';

const createV11 = (key: TestKey, overrides: Partial<Parameters<typeof createDID>[0]> = {}) =>
  createDIDWithKey(key, { method: V1_1, ...overrides });

describe.each([
  ['ML-DSA-44', 'mldsa44-jcs-2024'],
  ['ML-DSA-65', 'mldsa65-jcs-2024'],
  ['ML-DSA-87', 'mldsa87-jcs-2024'],
] as const)('a did:webvh:1.1 DID signed by %s', (algorithm, cryptosuite) => {
  test('createDID, updateDID and resolveDIDFromLog', async () => {
    const ml = await createMldsaKey(algorithm);
    const created = await createV11(ml);
    const [proof] = created.log[0].proof ?? [];
    expect(proof.cryptosuite).toBe(cryptosuite);
    expect(proof.verificationMethod).toBe(`${ml.did}#vm`);
    expect(proof.proofValue.startsWith('u')).toBe(true);

    const updated = await updateDID({ log: created.log, signer: ml.signer, updated: nextSecond(created.log) });
    const resolved = await resolveDIDFromLog(updated.log);
    expect(resolved.did).toBe(created.did);
    expect(resolved.meta.versionId).toBe(updated.log[1].versionId);
    expect(resolved.meta.updateKeys).toEqual([ml.multikey]);
  });

  test('a tampered entry fails verification', async () => {
    const ml = await createMldsaKey(algorithm);
    const created = await createV11(ml);
    const updated = await updateDID({ log: created.log, signer: ml.signer, updated: nextSecond(created.log) });
    const tampered = structuredClone(updated.log);
    tampered[1].proof![0].created = '2026-01-01T00:00:02Z';
    await expect(resolveDIDFromLog(tampered)).rejects.toThrow('Proof 0 failed verification');
  });

  test('a proofValue with the wrong multibase prefix fails verification', async () => {
    const ml = await createMldsaKey(algorithm);
    const { log } = await createV11(ml);
    const tampered = structuredClone(log);
    // Swapping only the prefix leaves base64url characters under a base58btc
    // prefix, so the value is corrupt.
    const proof = tampered[0].proof![0];
    proof.proofValue = `z${proof.proofValue.slice(1)}`;
    await expect(resolveDIDFromLog(tampered)).rejects.toThrow();
  });

  test('a proofValue with an unknown multibase prefix is refused', async () => {
    const ml = await createMldsaKey(algorithm);
    const { log } = await createV11(ml);
    const tampered = structuredClone(log);
    const proof = tampered[0].proof![0];
    proof.proofValue = `m${proof.proofValue.slice(1)}`;
    await expect(resolveDIDFromLog(tampered)).rejects.toThrow('Unsupported multibase encoding prefix: m');
  });
});

describe('proof cryptosuite and key type', () => {
  test('a cryptosuite that does not match the key type is rejected', async () => {
    // The specification's example: mldsa65-jcs-2024 with an Ed25519 key.
    const ed = await createEd25519Key();
    const log = await buildGenesis({
      parameters: { method: V1_1, updateKeys: [ed.multikey] },
      signers: [ed.signer],
      cryptosuite: 'mldsa65-jcs-2024',
    });
    expect(log[0].proof?.[0].cryptosuite).toBe('mldsa65-jcs-2024');
    await expect(resolveDIDFromLog(log)).rejects.toThrow(
      'Proof 0 cryptosuite mldsa65-jcs-2024 does not match its Ed25519 key; expected eddsa-jcs-2022'
    );

    // And an ML-DSA-44 key labelled with the other ML-DSA suite.
    const ml = await createMldsaKey('ML-DSA-44');
    const mislabelled = await buildGenesis({
      parameters: { method: V1_1, updateKeys: [ml.multikey] },
      signers: [ml.signer],
      cryptosuite: 'mldsa65-jcs-2024',
    });
    await expect(resolveDIDFromLog(mislabelled)).rejects.toThrow(
      'does not match its ML-DSA-44 key; expected mldsa44-jcs-2024'
    );
  });

  test('a proof using a cryptosuite that is not in the table is rejected', async () => {
    const ml = await createMldsaKey('ML-DSA-65');
    const created = await createV11(ml);
    const tampered = structuredClone(created.log);
    (tampered[0].proof![0] as { cryptosuite: string }).cryptosuite = 'ecdsa-jcs-2019';
    await expect(resolveDIDFromLog(tampered)).rejects.toThrow('Unknown cryptosuite ecdsa-jcs-2019');
  });

  test('mldsa87-jcs-2024 on an ML-DSA-65 key, and mldsa65-jcs-2024 on an ML-DSA-87 key, are rejected', async () => {
    const ml65 = await createMldsaKey('ML-DSA-65');
    const created = await createV11(ml65);
    const tampered = structuredClone(created.log);
    (tampered[0].proof![0] as { cryptosuite: string }).cryptosuite = 'mldsa87-jcs-2024';
    await expect(resolveDIDFromLog(tampered)).rejects.toThrow(
      'does not match its ML-DSA-65 key; expected mldsa65-jcs-2024'
    );

    const ml87 = await createMldsaKey('ML-DSA-87');
    const log = await buildGenesis({
      parameters: { method: V1_1, updateKeys: [ml87.multikey] },
      signers: [ml87.signer],
      cryptosuite: 'mldsa65-jcs-2024',
    });
    await expect(resolveDIDFromLog(log)).rejects.toThrow('does not match its ML-DSA-87 key; expected mldsa87-jcs-2024');
  });

  test('createDataIntegrityProofTemplate picks the suite from the did:key', async () => {
    const ed = await createEd25519Key();
    const ml44 = await createMldsaKey('ML-DSA-44');
    const ml65 = await createMldsaKey('ML-DSA-65');
    const ml87 = await createMldsaKey('ML-DSA-87');
    const suiteOf = (key: TestKey) =>
      createDataIntegrityProofTemplate({ verificationMethod: `${key.did}#${key.multikey}` }).cryptosuite;
    expect(suiteOf(ed)).toBe('eddsa-jcs-2022');
    expect(suiteOf(ml44)).toBe('mldsa44-jcs-2024');
    expect(suiteOf(ml65)).toBe('mldsa65-jcs-2024');
    expect(suiteOf(ml87)).toBe('mldsa87-jcs-2024');
    expect(createDataIntegrityProofTemplate({ verificationMethod: 'did:example:1#key-1' }).cryptosuite).toBe(
      'eddsa-jcs-2022'
    );
  });
});

describe('proof sets', () => {
  test('an entry signed with both an Ed25519 and an ML-DSA key resolves, in either order', async () => {
    const ed = await createEd25519Key();
    const ml = await createMldsaKey('ML-DSA-65');
    for (const signers of [
      [ed.signer, ml.signer],
      [ml.signer, ed.signer],
    ]) {
      const genesis = await buildGenesis({
        parameters: { method: V1_1, updateKeys: [ed.multikey, ml.multikey] },
        signers,
      });
      const log = await appendEntry({ log: genesis, parameters: {}, signers });
      expect(log[1].proof?.map((proof) => proof.cryptosuite).sort()).toEqual(['eddsa-jcs-2022', 'mldsa65-jcs-2024']);
      await expect(resolveDIDFromLog(log)).resolves.toMatchObject({ meta: { versionId: log[1].versionId } });
    }
  });

  test('one invalid proof in the set rejects the entry', async () => {
    const ed = await createEd25519Key();
    const ml = await createMldsaKey('ML-DSA-44');
    const log = await buildGenesis({
      parameters: { method: V1_1, updateKeys: [ed.multikey, ml.multikey] },
      signers: [ed.signer, ml.signer],
    });
    const tampered = structuredClone(log);
    tampered[0].proof![1].created = '2026-01-01T00:00:01Z';
    await expect(resolveDIDFromLog(tampered)).rejects.toThrow('Proof 1 failed verification');
  });

  test('under 1.1 a key must not sign more than one proof of an entry; under 1.0 it may', async () => {
    const ml = await createMldsaKey('ML-DSA-44');
    const twice = await buildGenesis({
      parameters: { method: V1_1, updateKeys: [ml.multikey] },
      signers: [ml.signer, ml.signer],
    });
    await expect(resolveDIDFromLog(twice)).rejects.toThrow(`Key ${ml.did}#vm signs more than one proof of the entry.`);

    const ed = await createEd25519Key();
    const edTwice11 = await buildGenesis({
      parameters: { method: V1_1, updateKeys: [ed.multikey] },
      signers: [ed.signer, ed.signer],
    });
    await expect(resolveDIDFromLog(edTwice11)).rejects.toThrow('signs more than one proof of the entry.');

    const edTwice10 = await buildGenesis({
      parameters: { method: V1_0, updateKeys: [ed.multikey] },
      signers: [ed.signer, ed.signer],
    });
    await expect(resolveDIDFromLog(edTwice10)).resolves.toBeDefined();
  });
});

describe('ML-DSA signing input', () => {
  // Inputs built here, not by the library.
  const document = {
    versionId: '1-QmExample',
    versionTime: '2026-01-01T00:00:00Z',
    parameters: { method: 'did:webvh:1.1', updateKeys: ['ukCexample'] },
    state: { id: 'did:webvh:QmExample:example.com', alsoKnownAs: ['https://example.com/\u00e9'] },
  };
  const proofOptions = (cryptosuite: DataIntegrityProofTemplate['cryptosuite']): DataIntegrityProofTemplate => ({
    type: 'DataIntegrityProof',
    cryptosuite,
    verificationMethod: 'did:key:ukCexample#ukCexample',
    created: '2026-01-01T00:00:00Z',
    proofPurpose: 'assertionMethod',
  });
  const encoder = new TextEncoder();
  const concat = (a: Uint8Array, b: Uint8Array) => new Uint8Array([...a, ...b]);

  test.each([
    ['mldsa44-jcs-2024', createMldsa44, sha256],
    ['mldsa65-jcs-2024', createMldsa65, sha384],
    ['mldsa87-jcs-2024', createMldsa87, sha512],
  ] as const)('%s equals the mldsa-signature createVerifyData output', async (cryptosuite, create, hash) => {
    const proof = proofOptions(cryptosuite);
    const ours = await createSigningInput(document, proof);

    const suite = create();
    const theirs = await suite.createVerifyData({
      cryptosuite: suite,
      document: structuredClone(document),
      proof: { ...proof },
    });
    expect(ours).toEqual(theirs);

    // The hash of the canonical proof options, then that of the document.
    const expected = concat(
      hash(encoder.encode(canonicalizeStrict(proof))),
      hash(encoder.encode(canonicalizeStrict(document)))
    );
    expect(ours).toEqual(expected);

    // The arguments are not modified.
    expect(proof).toEqual(proofOptions(cryptosuite));
  });

  test('eddsa-jcs-2022 keeps the prepareDataForSigning input', async () => {
    const proof = proofOptions('eddsa-jcs-2022');
    expect(await createSigningInput(document, proof)).toEqual(await prepareDataForSigning(document, proof));
  });
});

describe('defaultWebvhLogVerifier', () => {
  const data = new TextEncoder().encode('signing input');

  test.each(['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87'] as const)('verifies %s signatures', async (algorithm) => {
    const keyPair = await generate({ algorithm });
    const { publicKey } = await keyPair.export({ publicKey: true, raw: true });
    const signature = await keyPair.didKeySigner().sign({ data });
    await expect(defaultWebvhLogVerifier.verify(signature, data, publicKey!, algorithm)).resolves.toBe(true);
    const other = new TextEncoder().encode('other input');
    await expect(defaultWebvhLogVerifier.verify(signature, other, publicKey!, algorithm)).resolves.toBe(false);
  });

  test('verifies Ed25519 when the algorithm is Ed25519 or omitted', async () => {
    const keyPair = ed25519.generateKeyPair();
    const signature = ed25519.sign(keyPair.secretKey, data);
    await expect(defaultWebvhLogVerifier.verify(signature, data, keyPair.publicKey, 'Ed25519')).resolves.toBe(true);
    await expect(defaultWebvhLogVerifier.verify(signature, data, keyPair.publicKey)).resolves.toBe(true);
    const other = new TextEncoder().encode('other input');
    await expect(defaultWebvhLogVerifier.verify(signature, other, keyPair.publicKey)).resolves.toBe(false);
  });

  test('an unsupported algorithm throws', async () => {
    await expect(
      defaultWebvhLogVerifier.verify(new Uint8Array(1), data, new Uint8Array(32), 'SLH-DSA-128s' as KeyAlgorithm)
    ).rejects.toThrow('Unsupported key algorithm: SLH-DSA-128s');
  });

  test('resolution passes the key algorithm to a custom verifier', async () => {
    const seen: (KeyAlgorithm | undefined)[] = [];
    const recording: Verifier = {
      verify: (signature, message, publicKey, algorithm) => {
        seen.push(algorithm);
        return defaultWebvhLogVerifier.verify(signature, message, publicKey, algorithm);
      },
    };
    const ed = await createEd25519Key();
    const ml = await createMldsaKey('ML-DSA-44');
    const log = await buildGenesis({
      parameters: { method: V1_1, updateKeys: [ed.multikey, ml.multikey] },
      signers: [ed.signer, ml.signer],
    });
    await resolveDIDFromLog(log, { verifier: recording });
    expect(seen).toEqual(['Ed25519', 'ML-DSA-44']);
  });

  test('a custom Ed25519-only verifier with three parameters still resolves a 1.0 log, and fails an ML-DSA one', async () => {
    const key = await generateTestVerificationMethod();
    const edOnly = createTestVerifier(key);
    const ed = await createEd25519Key();
    const created = await createDID({
      address: 'example.com',
      signer: ed.signer,
      updateKeys: [ed.multikey],
      verificationMethods: [ed.vm],
      verifier: edOnly,
    });
    await expect(resolveDIDFromLog(created.log, { verifier: edOnly })).resolves.toBeDefined();

    const ml = await createMldsaKey('ML-DSA-44');
    const pq = await createV11(ml);
    await expect(resolveDIDFromLog(pq.log, { verifier: edOnly })).rejects.toThrow('Proof 0 failed verification');
  });
});

describe('signerFromDidKeySigner', () => {
  test('accepts the #vm id of an @interop/mldsa-multikey didKeySigner and the #<multikey> id', async () => {
    const keyPair = await generate({ algorithm: 'ML-DSA-44' });
    const didKeySigner = keyPair.didKeySigner();
    const multikey = keyPair.publicKeyMultibase;
    expect(didKeySigner.id).toBe(`did:key:${multikey}#vm`);
    for (const signer of [
      signerFromDidKeySigner(didKeySigner),
      signerFromDidKeySigner({
        id: `did:key:${multikey}#${multikey}`,
        algorithm: 'ML-DSA-44',
        sign: didKeySigner.sign,
      }),
    ]) {
      const created = await createDID({
        address: 'example.com',
        method: V1_1,
        signer,
        updateKeys: [multikey],
        verificationMethods: [{ type: 'Multikey', publicKeyMultibase: multikey }],
      });
      expect(created.log[0].proof?.[0].verificationMethod).toBe(signer.getVerificationMethodId());
      await expect(resolveDIDFromLog(created.log)).resolves.toBeDefined();
    }
  });

  test('refuses a fragmentless id, another fragment, and #vm on an Ed25519 key', async () => {
    const keyPair = await generate({ algorithm: 'ML-DSA-44' });
    const { sign } = keyPair.didKeySigner();
    const multikey = keyPair.publicKeyMultibase;
    const ed = await createEd25519Key();
    for (const id of [`did:key:${multikey}`, `did:key:${multikey}#key-1`, `did:key:${ed.multikey}#vm`]) {
      expect(() => signerFromDidKeySigner({ id, algorithm: 'ML-DSA-44', sign })).toThrow(
        'Signer id must be of the form'
      );
    }
  });
});

describe('ML-DSA witnesses', () => {
  const witnessedLog = async (threshold: number, witnesses: TestKey[]) => {
    const ml = await createMldsaKey('ML-DSA-44');
    const created = await createV11(ml, {
      witness: { threshold, witnesses: witnesses.map((witness) => ({ id: witness.did })) },
    });
    return { ml, log: created.log };
  };

  test('a threshold met by ML-DSA witness proofs resolves', async () => {
    const w44 = await createMldsaKey('ML-DSA-44');
    const w65 = await createMldsaKey('ML-DSA-65');
    const w87 = await createMldsaKey('ML-DSA-87');
    const { log } = await witnessedLog(3, [w44, w65, w87]);

    const first = await signWitnessProofEntry({
      trustedLog: [],
      candidateLog: log,
      witnessSigner: w44.signer,
      witnessProofs: [],
    });
    const second = await signWitnessProofEntry({
      trustedLog: [],
      candidateLog: log,
      witnessSigner: w65.signer,
      witnessProofs: [],
    });
    const third = await signWitnessProofEntry({
      trustedLog: [],
      candidateLog: log,
      witnessSigner: w87.signer,
      witnessProofs: [],
    });
    expect(first.proof[0].cryptosuite).toBe('mldsa44-jcs-2024');
    expect(second.proof[0].cryptosuite).toBe('mldsa65-jcs-2024');
    expect(third.proof[0].cryptosuite).toBe('mldsa87-jcs-2024');
    const witnessProofs = [{ versionId: log[0].versionId, proof: [...first.proof, ...second.proof, ...third.proof] }];

    const resolved = await resolveDIDFromLog(log, { witnessProofs });
    expect(resolved.meta.witness?.threshold).toBe(3);
  });

  test('a threshold not met is reported', async () => {
    const w44 = await createMldsaKey('ML-DSA-44');
    const w65 = await createMldsaKey('ML-DSA-65');
    const { log } = await witnessedLog(2, [w44, w65]);
    const first = await signWitnessProofEntry({
      trustedLog: [],
      candidateLog: log,
      witnessSigner: w44.signer,
      witnessProofs: [],
    });

    await expect(resolveDIDFromLog(log, { witnessProofs: [first] })).rejects.toThrow(
      `Witness threshold not met for version ${log[0].versionId}: got 1, need 2`
    );

    // A proofValue with only its prefix swapped is corrupt and does not count.
    const reencoded = structuredClone(first);
    reencoded.proof[0].proofValue = `z${reencoded.proof[0].proofValue.slice(1)}`;
    const second = await signWitnessProofEntry({
      trustedLog: [],
      candidateLog: log,
      witnessSigner: w65.signer,
      witnessProofs: [],
    });
    await expect(resolveDIDFromLog(log, { witnessProofs: [reencoded, second] })).rejects.toThrow('got 1, need 2');
  });

  test('a mixed list counts Ed25519 and ML-DSA witnesses', async () => {
    const wEd = await createEd25519Key();
    const wMl = await createMldsaKey('ML-DSA-65');
    const { log } = await witnessedLog(2, [wEd, wMl]);
    const edProof = await signWitnessProofEntry({
      trustedLog: [],
      candidateLog: log,
      witnessSigner: wEd.signer,
      witnessProofs: [],
    });
    const mlProof = await signWitnessProofEntry({
      trustedLog: [],
      candidateLog: log,
      witnessSigner: wMl.signer,
      witnessProofs: [],
    });
    await expect(resolveDIDFromLog(log, { witnessProofs: [edProof, mlProof] })).resolves.toBeDefined();
  });

  test('createWitnessProof builds an ML-DSA witness proof', async () => {
    const w = await createMldsaKey('ML-DSA-44');
    const { log } = await witnessedLog(1, [w]);
    const verificationMethod = `${w.did}#${w.multikey}`;
    const proof = await createWitnessProof(
      async (doc, template) => ({ proof: await w.signer.sign({ document: doc, proof: template! }) }),
      log[0].versionId,
      verificationMethod
    );
    expect(proof.cryptosuite).toBe('mldsa44-jcs-2024');
    await expect(
      resolveDIDFromLog(log, { witnessProofs: [{ versionId: log[0].versionId, proof: [proof] }] })
    ).resolves.toBeDefined();
  });

  test('an ML-DSA witness is rejected under 1.0', async () => {
    const ed = await createEd25519Key();
    const w = await createMldsaKey('ML-DSA-44');
    const log: DIDLog = await buildGenesis({
      parameters: { method: V1_0, updateKeys: [ed.multikey], witness: { threshold: 1, witnesses: [{ id: w.did }] } },
      signers: [ed.signer],
    });
    await expect(resolveDIDFromLog(log, { witnessProofs: [] })).rejects.toThrow(
      `Witness DID key type must be Ed25519 (multicodec 0xed01) under did:webvh:1.0: ${w.did}`
    );
  });

  test('the upgrading entry may set an ML-DSA witness list', async () => {
    const ed = await createEd25519Key();
    const w = await createMldsaKey('ML-DSA-65');
    const created = await createDID({
      address: 'example.com',
      signer: ed.signer,
      updateKeys: [ed.multikey],
      verificationMethods: [ed.vm],
      created: '2026-01-01T00:00:00Z',
    });
    await expect(
      updateDID({ log: created.log, signer: ed.signer, witness: { threshold: 1, witnesses: [{ id: w.did }] } })
    ).rejects.toThrow('Witness DID key type must be Ed25519');

    const upgraded = await updateDID({
      log: created.log,
      signer: ed.signer,
      method: V1_1,
      witness: { threshold: 1, witnesses: [{ id: w.did }] },
      updated: nextSecond(created.log),
    });
    const proof = await signWitnessProofEntry({
      trustedLog: created.log,
      candidateLog: upgraded.log,
      witnessSigner: w.signer,
      witnessProofs: [],
    });
    await expect(resolveDIDFromLog(upgraded.log, { witnessProofs: [proof] })).resolves.toMatchObject({
      meta: { versionId: upgraded.log[1].versionId },
    });
  });
});

describe('did:vh permits only eddsa-jcs-2022', () => {
  test('createDID and updateDID refuse ML-DSA signers, keys, witnesses and did:webvh:1.1', async () => {
    const ed = await createEd25519Key();
    const ml = await createMldsaKey('ML-DSA-44');
    const base = { signer: ed.signer, updateKeys: [ed.multikey], verificationMethods: [ed.vm] };
    await expect(vh.createDID({ ...base, signer: ml.signer })).rejects.toThrow(
      'ML-DSA-44 keys are not permitted by did:vh:1.0'
    );
    await expect(vh.createDID({ ...base, updateKeys: [ml.multikey] })).rejects.toThrow(
      'Invalid updateKeys[0]: ML-DSA-44 keys are not permitted by did:vh:1.0'
    );
    await expect(vh.createDID({ ...base, witness: { threshold: 1, witnesses: [{ id: ml.did }] } })).rejects.toThrow(
      `Witness DID key type must be Ed25519 (multicodec 0xed01) under did:vh:1.0: ${ml.did}`
    );
    await expect(vh.createDID({ ...base, method: V1_1 })).rejects.toThrow(
      "'did:webvh:1.1' is not a supported method version."
    );

    const ml87 = await createMldsaKey('ML-DSA-87');
    await expect(vh.createDID({ ...base, signer: ml87.signer })).rejects.toThrow(
      'ML-DSA-87 keys are not permitted by did:vh:1.0'
    );
    await expect(vh.createDID({ ...base, updateKeys: [ml87.multikey] })).rejects.toThrow(
      'Invalid updateKeys[0]: ML-DSA-87 keys are not permitted by did:vh:1.0'
    );

    const created = await vh.createDID(base);
    await expect(vh.updateDID({ log: created.log, signer: ml.signer })).rejects.toThrow(
      'ML-DSA-44 keys are not permitted by did:vh:1.0'
    );
    await expect(vh.updateDID({ log: created.log, signer: ed.signer, method: V1_1 })).rejects.toThrow(
      "'did:webvh:1.1' is not a supported method version."
    );
  });

  test.each([
    ['ML-DSA-65', 'mldsa65-jcs-2024'],
    ['ML-DSA-87', 'mldsa87-jcs-2024'],
  ] as const)('resolution rejects %s proofs and witnesses', async (algorithm, cryptosuite) => {
    const ml = await createMldsaKey(algorithm);
    const proofLog = await buildGenesis({
      method: 'vh',
      versionTime: '2026-01-01T00:00:00Z',
      parameters: { method: 'did:vh:1.0', updateKeys: [ml.multikey] },
      signers: [ml.signer],
    });
    await expect(vh.resolveDIDFromLog(proofLog)).rejects.toThrow(
      `Cryptosuite ${cryptosuite} is not permitted for this entry; permitted: eddsa-jcs-2022`
    );

    const ed = await createEd25519Key();
    const witnessLog = await buildGenesis({
      method: 'vh',
      parameters: {
        method: 'did:vh:1.0',
        updateKeys: [ed.multikey],
        witness: { threshold: 1, witnesses: [{ id: ml.did }] },
      },
      signers: [ed.signer],
    });
    await expect(vh.resolveDIDFromLog(witnessLog)).rejects.toThrow(
      `Witness DID key type must be Ed25519 (multicodec 0xed01) under did:vh:1.0: ${ml.did}`
    );
  });
});

describe('did:vh pre-rotation', () => {
  test('a did:vh log cannot reveal an ML-DSA key', async () => {
    const ed = await createEd25519Key();
    const ed2 = await createEd25519Key();
    const ml = await createMldsaKey('ML-DSA-44');
    const genesis = await buildGenesis({
      method: 'vh',
      parameters: {
        method: 'did:vh:1.0',
        updateKeys: [ed.multikey],
        nextKeyHashes: [await deriveNextKeyHash(ed2.multikey), await deriveNextKeyHash(ml.multikey)],
      },
      signers: [ed.signer],
    });
    const log = await appendEntry({
      log: genesis,
      parameters: { updateKeys: [ed2.multikey, ml.multikey], nextKeyHashes: [] },
      signers: [ed2.signer],
    });
    await expect(vh.resolveDIDFromLog(log)).rejects.toThrow(
      'Invalid next key: ML-DSA-44 keys are not permitted by did:vh:1.0'
    );
  });
});

describe('proofs over a did:key no cryptosuite signs with', () => {
  test('createDataIntegrityProofTemplate, createWitnessProof and createDocumentSigner refuse them', async () => {
    const ed = await createEd25519Key();
    const x25519 = multibaseEncode(new Uint8Array([0xec, 0x01, ...new Uint8Array(32)]), MultibaseEncoding.BASE58_BTC);
    const vmX25519 = `did:key:${x25519}#${x25519}`;
    expect(() => createDataIntegrityProofTemplate({ verificationMethod: vmX25519 })).toThrow(
      `Cannot create a proof for ${vmX25519}: Unsupported key type for a proof: multicodec 0xec`
    );

    await expect(
      createWitnessProof(async () => ({ proof: { proofValue: 'zunused' } }), '1-Qm', vmX25519)
    ).rejects.toThrow('Unsupported key type for a proof: multicodec 0xec');

    const documentSigner = createDocumentSigner(ed.signer, vmX25519);
    const consoleError = vi.spyOn(console, 'error').mockImplementation(() => {});
    await expect(documentSigner({ id: 'did:example:1' })).rejects.toThrow(
      'Document signing failure: Cannot create a proof for'
    );
    consoleError.mockRestore();
  });

  test('ids that are not a did:key, or whose key does not decode, keep eddsa-jcs-2022', () => {
    for (const verificationMethod of ['did:example:1#key-1', 'did:key:zTest#zTest', 'did:key:uAAAA#uAAAA']) {
      expect(createDataIntegrityProofTemplate({ verificationMethod }).cryptosuite, verificationMethod).toBe(
        'eddsa-jcs-2022'
      );
    }
  });
});
