import { describe, expect, test } from 'vitest';
import { VH_METHOD_PROTOCOL_V1_0 } from '../src/constants.js';
import { signDataIntegrityProof } from '../src/cryptography.js';
import { decodeProofKey } from '../src/cryptosuites.js';
import type {
  DataIntegrityCryptosuite,
  DataIntegrityProof,
  DataIntegrityProofTemplate,
  DIDLog,
  Signer,
} from '../src/interfaces.js';
import { resolveDIDFromLog } from '../src/method.js';
import { deriveNextKeyHash } from '../src/utils/crypto.js';
import { MultibaseEncoding } from '../src/utils/multiformats.js';
import * as vh from '../src/vh.js';
import {
  appendEntry,
  buildGenesis,
  createEd25519Key,
  createMldsaKey,
  type TestKey,
  V1_0,
  V1_1,
  withProofValueEncoding,
  withVerificationMethodId,
} from './mldsa-helpers.js';

const VH_1_0 = VH_METHOD_PROTOCOL_V1_0;

const DID_KEY_FORM = 'did:key verificationMethod must be did:key:<multikey>#<multikey>';

/** A genesis entry of `method` with `parameters`, signed by `signers`, resolved under its method. */
async function resolveGenesis({
  method,
  parameters,
  signers,
  cryptosuite,
}: {
  method: string;
  parameters: Record<string, unknown>;
  signers: Signer[];
  cryptosuite?: DataIntegrityCryptosuite;
}) {
  if (method === VH_1_0) {
    const log = await buildGenesis({ method: 'vh', parameters: { method, ...parameters }, signers, cryptosuite });
    return vh.resolveDIDFromLog(log);
  }
  const log = await buildGenesis({ parameters: { method, ...parameters }, signers, cryptosuite });
  return resolveDIDFromLog(log);
}

describe('did:key verification method forms of log entry proofs', () => {
  test.each([V1_0, V1_1, VH_1_0])('%s: an Ed25519 key with #vm is refused', async (method) => {
    const ed = await createEd25519Key();
    const signer = withVerificationMethodId(ed.signer, `${ed.did}#vm`);
    await expect(
      resolveGenesis({ method, parameters: { updateKeys: [ed.multikey] }, signers: [signer] })
    ).rejects.toThrow(DID_KEY_FORM);
  });

  test.each([V1_0, V1_1, VH_1_0])('%s: a fragmentless Ed25519 did:key is refused', async (method) => {
    const ed = await createEd25519Key();
    const signer = withVerificationMethodId(ed.signer, ed.did);
    await expect(
      resolveGenesis({ method, parameters: { updateKeys: [ed.multikey] }, signers: [signer] })
    ).rejects.toThrow(DID_KEY_FORM);
  });

  test.each([
    ['#key-1', (ml: TestKey) => `${ml.did}#key-1`],
    ['no fragment', (ml: TestKey) => ml.did],
  ])('an ML-DSA key with %s is refused', async (_label, verificationMethod) => {
    const ml = await createMldsaKey('ML-DSA-44');
    const signer = withVerificationMethodId(ml.signer, verificationMethod(ml));
    await expect(
      resolveGenesis({
        method: V1_1,
        parameters: { updateKeys: [ml.multikey] },
        signers: [signer],
        cryptosuite: 'mldsa44-jcs-2024',
      })
    ).rejects.toThrow(DID_KEY_FORM);
  });

  test('an ML-DSA key with #<multikey> and with #vm is accepted, on the genesis and on a later entry', async () => {
    const ml = await createMldsaKey('ML-DSA-65');
    const longForm = withVerificationMethodId(ml.signer, `${ml.did}#${ml.multikey}`);
    expect(ml.signer.getVerificationMethodId()).toBe(`${ml.did}#vm`);
    for (const [first, second] of [
      [ml.signer, longForm],
      [longForm, ml.signer],
    ]) {
      const genesis = await buildGenesis({ parameters: { method: V1_1, updateKeys: [ml.multikey] }, signers: [first] });
      const log = await appendEntry({ log: genesis, parameters: {}, signers: [second] });
      expect(log.map((entry) => entry.proof?.[0].verificationMethod)).toEqual([
        first.getVerificationMethodId(),
        second.getVerificationMethodId(),
      ]);
      await expect(resolveDIDFromLog(log)).resolves.toMatchObject({ meta: { versionId: log[1].versionId } });
    }
  });

  test('#vm and #<multikey> name one key: under 1.1 they cannot both sign an entry', async () => {
    const ml = await createMldsaKey('ML-DSA-44');
    const longForm = withVerificationMethodId(ml.signer, `${ml.did}#${ml.multikey}`);
    const log = await buildGenesis({
      parameters: { method: V1_1, updateKeys: [ml.multikey] },
      signers: [ml.signer, longForm],
    });
    await expect(resolveDIDFromLog(log)).rejects.toThrow(
      `Key ${ml.did}#${ml.multikey} signs more than one proof of the entry.`
    );
  });
});

/** `signer`, with the multibase prefix of its `proofValue` replaced and the rest kept. */
function withProofValuePrefix(signer: Signer, prefix: string): Signer {
  return {
    async sign(input) {
      const { proofValue } = await signer.sign(input);
      return { proofValue: `${prefix}${proofValue.slice(1)}` };
    },
    getVerificationMethodId: () => signer.getVerificationMethodId(),
  };
}

describe('proofValue encoding of log entry proofs', () => {
  test.each([V1_0, V1_1, VH_1_0])('%s: a base64url eddsa-jcs-2022 proofValue is accepted', async (method) => {
    const ed = await createEd25519Key();
    const signer = withProofValueEncoding(ed.signer, MultibaseEncoding.BASE64URL_NO_PAD);
    await expect(
      resolveGenesis({ method, parameters: { updateKeys: [ed.multikey] }, signers: [signer] })
    ).resolves.toBeDefined();
  });

  test.each([V1_0, V1_1, VH_1_0])('%s: a prefix-swapped proofValue fails verification', async (method) => {
    const ed = await createEd25519Key();
    const signer = withProofValuePrefix(ed.signer, 'u');
    await expect(
      resolveGenesis({ method, parameters: { updateKeys: [ed.multikey] }, signers: [signer] })
    ).rejects.toThrow();
  });

  test.each([V1_0, V1_1, VH_1_0])('%s: a proofValue with an unknown multibase prefix is refused', async (method) => {
    const ed = await createEd25519Key();
    const signer = withProofValuePrefix(ed.signer, 'm');
    await expect(
      resolveGenesis({ method, parameters: { updateKeys: [ed.multikey] }, signers: [signer] })
    ).rejects.toThrow('Unsupported multibase encoding prefix: m');
  });
});

describe('the proof member of a log entry', () => {
  test('a single proof object, not in an array, is accepted on the genesis and a later entry', async () => {
    const ml = await createMldsaKey('ML-DSA-44');
    const genesis = await buildGenesis({
      parameters: { method: V1_1, updateKeys: [ml.multikey] },
      signers: [ml.signer],
    });
    const log = await appendEntry({ log: genesis, parameters: {}, signers: [ml.signer] });
    const unwrapped = log.map((entry) => ({ ...entry, proof: entry.proof?.[0] })) as unknown as DIDLog;
    await expect(resolveDIDFromLog(unwrapped)).resolves.toMatchObject({ meta: { versionId: log[1].versionId } });
  });

  const replaceProof = (log: DIDLog, index: number, proof: unknown): DIDLog =>
    log.map((entry, i) => {
      if (i !== index) {
        return entry;
      }
      const { proof: _proof, ...rest } = entry;
      return (proof === undefined ? rest : { ...rest, proof }) as DIDLog[number];
    });

  test.each([
    ['a string', 'z3abc', 'Proof 0 of the DID log entry must be a JSON object'],
    ['an array holding a string', ['z3abc'], 'Proof 0 of the DID log entry must be a JSON object'],
    ['a proof with no verificationMethod', [{ type: 'DataIntegrityProof' }], 'must have a string verificationMethod'],
    ['an empty array', [], 'Missing proof in DID log entry'],
    ['missing', undefined, 'Missing proof in DID log entry'],
  ])('%s is refused on the genesis and on a later entry', async (_label, proof, message) => {
    const ed = await createEd25519Key();
    const genesis = await buildGenesis({
      parameters: { method: V1_0, updateKeys: [ed.multikey] },
      signers: [ed.signer],
    });
    const log = await appendEntry({ log: genesis, parameters: {}, signers: [ed.signer] });
    await expect(resolveDIDFromLog(replaceProof(log, 0, proof))).rejects.toThrow(message);
    await expect(resolveDIDFromLog(replaceProof(log, 1, proof))).rejects.toThrow(message);
  });
});

describe('unknown method values at resolution', () => {
  const values: [string, unknown][] = [
    ['did:webvh:9.9', 'did:webvh:9.9'],
    ['did:webvh:1.0.1', 'did:webvh:1.0.1'],
    ['did:tdw:0.4', 'did:tdw:0.4'],
    ['an empty string', ''],
    ['a number', 1.1],
  ];

  test.each(values)('%s on the genesis entry is refused', async (_label, method) => {
    const ed = await createEd25519Key();
    const log = await buildGenesis({ parameters: { method, updateKeys: [ed.multikey] }, signers: [ed.signer] });
    await expect(resolveDIDFromLog(log)).rejects.toThrow(`'${method}' is not a supported method version.`);
  });

  test.each(values)('%s on a later entry is refused', async (_label, method) => {
    const ed = await createEd25519Key();
    const genesis = await buildGenesis({
      parameters: { method: V1_0, updateKeys: [ed.multikey] },
      signers: [ed.signer],
    });
    const log = await appendEntry({ log: genesis, parameters: { method }, signers: [ed.signer] });
    const message =
      typeof method === 'string'
        ? `version '2' has unsupported or downgraded method '${method}'; expected 'did:webvh:1.0' or 'did:webvh:1.1'`
        : "version '2' parameter 'method' must be a string";
    await expect(resolveDIDFromLog(log)).rejects.toThrow(message);
  });
});

describe('witness proof forms', () => {
  /** A witness proof by `key` under `verificationMethod`, with the cryptosuite of the key's type. */
  async function witnessProof(
    key: TestKey,
    versionId: string,
    verificationMethod: string,
    signer: Signer = key.signer
  ): Promise<DataIntegrityProof> {
    const template: DataIntegrityProofTemplate = {
      type: 'DataIntegrityProof',
      cryptosuite: decodeProofKey(key.multikey).suite.name,
      verificationMethod,
      created: '2026-01-01T00:00:00Z',
      proofPurpose: 'assertionMethod',
    };
    return signDataIntegrityProof({ versionId }, template, signer);
  }

  async function witnessedLog(method: string, threshold: number, witnesses: TestKey[]): Promise<DIDLog> {
    const ed = await createEd25519Key();
    return buildGenesis({
      parameters: {
        method,
        updateKeys: [ed.multikey],
        witness: { threshold, witnesses: witnesses.map((witness) => ({ id: witness.did })) },
      },
      signers: [ed.signer],
    });
  }

  const resolveWith = (log: DIDLog, proof: DataIntegrityProof[]) =>
    resolveDIDFromLog(log, { witnessProofs: [{ versionId: log[0].versionId, proof }] });

  test('#vm and #<multikey> proofs from one ML-DSA witness count once', async () => {
    const w = await createMldsaKey('ML-DSA-44');
    const other = await createMldsaKey('ML-DSA-65');
    const log = await witnessedLog(V1_1, 2, [w, other]);
    const versionId = log[0].versionId;
    const proofs = [
      await witnessProof(w, versionId, `${w.did}#vm`),
      await witnessProof(w, versionId, `${w.did}#${w.multikey}`),
    ];
    await expect(resolveWith(log, proofs)).rejects.toThrow(
      `Witness threshold not met for version ${versionId}: got 1, need 2`
    );
    // Control: the second witness's proof meets the threshold.
    await expect(
      resolveWith(log, [...proofs, await witnessProof(other, versionId, `${other.did}#vm`)])
    ).resolves.toBeDefined();
  });

  test('a #vm ML-DSA witness proof counts toward the threshold', async () => {
    const w = await createMldsaKey('ML-DSA-65');
    const log = await witnessedLog(V1_1, 1, [w]);
    const proof = await witnessProof(w, log[0].versionId, `${w.did}#vm`);
    expect(proof.cryptosuite).toBe('mldsa65-jcs-2024');
    await expect(resolveWith(log, [proof])).resolves.toMatchObject({ meta: { witness: { threshold: 1 } } });
  });

  test('ML-DSA witness proofs with another fragment or none do not count', async () => {
    const w = await createMldsaKey('ML-DSA-44');
    const log = await witnessedLog(V1_1, 1, [w]);
    for (const verificationMethod of [w.did, `${w.did}#key-1`]) {
      const proof = await witnessProof(w, log[0].versionId, verificationMethod);
      await expect(resolveWith(log, [proof])).rejects.toThrow('got 0, need 1');
    }
  });

  test('a prefix-swapped ML-DSA witness proofValue does not count', async () => {
    const w = await createMldsaKey('ML-DSA-44');
    const log = await witnessedLog(V1_1, 1, [w]);
    const proof = await witnessProof(w, log[0].versionId, `${w.did}#vm`);
    // @scure/base refuses to base58-encode more than 2048 bytes, so the
    // proofValue only gets the base58btc multibase prefix and is corrupt.
    await expect(resolveWith(log, [{ ...proof, proofValue: `z${proof.proofValue.slice(1)}` }])).rejects.toThrow(
      'got 0, need 1'
    );
  });

  test.each([V1_0, V1_1])('%s: a base64url eddsa-jcs-2022 witness proofValue counts', async (method) => {
    const w = await createEd25519Key();
    const log = await witnessedLog(method, 1, [w]);
    const verificationMethod = `${w.did}#${w.multikey}`;
    const encoded = withProofValueEncoding(w.signer, MultibaseEncoding.BASE64URL_NO_PAD);
    const proof = await witnessProof(w, log[0].versionId, verificationMethod, encoded);
    expect(proof.proofValue.startsWith('u')).toBe(true);
    await expect(resolveWith(log, [proof])).resolves.toMatchObject({ meta: { witness: { threshold: 1 } } });
  });

  test.each([V1_0, V1_1])('%s: Ed25519 witness proofs with #vm or no fragment do not count', async (method) => {
    const w = await createEd25519Key();
    const log = await witnessedLog(method, 1, [w]);
    for (const verificationMethod of [w.did, `${w.did}#vm`]) {
      await expect(resolveWith(log, [await witnessProof(w, log[0].versionId, verificationMethod)])).rejects.toThrow(
        'got 0, need 1'
      );
    }
  });
});

describe('did:webvh: no entry is accepted after one that sets updateKeys to []', () => {
  const NOT_AUTHORIZED = 'is not authorized to update.';

  test('1.0 without pre-rotation: the old key, a new key, and a raise to 1.1 are all refused', async () => {
    const ed = await createEd25519Key();
    const ed2 = await createEd25519Key();
    const ml = await createMldsaKey('ML-DSA-44');
    const genesis = await buildGenesis({
      parameters: { method: V1_0, updateKeys: [ed.multikey] },
      signers: [ed.signer],
    });
    for (const emptied of [[], null]) {
      const log = await appendEntry({ log: genesis, parameters: { updateKeys: emptied }, signers: [ed.signer] });
      await expect(resolveDIDFromLog(log)).resolves.toMatchObject({ meta: { updateKeys: [] } });

      const attempts: [Record<string, unknown>, Signer[]][] = [
        [{}, [ed.signer]],
        [{ updateKeys: [ed.multikey] }, [ed.signer]],
        [{ updateKeys: [ed2.multikey] }, [ed2.signer]],
        [{ nextKeyHashes: [await deriveNextKeyHash(ed2.multikey)] }, [ed.signer]],
        [{ method: V1_1 }, [ed.signer]],
        [{ method: V1_1, updateKeys: [ed.multikey, ml.multikey] }, [ed.signer]],
        [{ method: V1_1, updateKeys: [ml.multikey] }, [ml.signer]],
        [{ method: V1_1 }, [ed.signer, ml.signer]],
      ];
      for (const [parameters, signers] of attempts) {
        const next = await appendEntry({ log, parameters, signers });
        await expect(resolveDIDFromLog(next)).rejects.toThrow(NOT_AUTHORIZED);
      }
    }
  });

  test('1.1 without pre-rotation: the old keys are refused', async () => {
    const ed = await createEd25519Key();
    const ml = await createMldsaKey('ML-DSA-44');
    const ml2 = await createMldsaKey('ML-DSA-65');
    const genesis = await buildGenesis({
      parameters: { method: V1_1, updateKeys: [ml.multikey, ed.multikey] },
      signers: [ml.signer],
    });
    const log = await appendEntry({ log: genesis, parameters: { updateKeys: [] }, signers: [ml.signer] });
    await expect(resolveDIDFromLog(log)).resolves.toMatchObject({ meta: { updateKeys: [] } });

    const attempts: [Record<string, unknown>, Signer[]][] = [
      [{}, [ml.signer]],
      [{}, [ml.signer, ed.signer]],
      [{ updateKeys: [ml.multikey] }, [ml.signer]],
      [{ updateKeys: [ml2.multikey] }, [ml2.signer]],
      [{ method: V1_1 }, [ml.signer]],
    ];
    for (const [parameters, signers] of attempts) {
      const next = await appendEntry({ log, parameters, signers });
      await expect(resolveDIDFromLog(next)).rejects.toThrow(NOT_AUTHORIZED);
    }
  });

  test.each([V1_0, V1_1])(
    '%s with pre-rotation: an entry setting updateKeys to [] while pre-rotation is active is refused',
    async (method) => {
      const k1 = method === V1_1 ? await createMldsaKey('ML-DSA-44') : await createEd25519Key();
      const k2 = method === V1_1 ? await createMldsaKey('ML-DSA-44') : await createEd25519Key();
      const genesis = await buildGenesis({
        parameters: { method, updateKeys: [k1.multikey], nextKeyHashes: [await deriveNextKeyHash(k2.multikey)] },
        signers: [k1.signer],
      });
      // Under pre-rotation an entry is authorized by the keys it reveals, so
      // one that reveals none cannot be signed by anyone.
      for (const signer of [k1.signer, k2.signer]) {
        for (const nextKeyHashes of [[], [await deriveNextKeyHash(k2.multikey)]]) {
          const log = await appendEntry({
            log: genesis,
            parameters: { updateKeys: [], nextKeyHashes },
            signers: [signer],
          });
          await expect(resolveDIDFromLog(log)).rejects.toThrow(NOT_AUTHORIZED);
        }
      }
    }
  );

  test.each([V1_0, V1_1])(
    '%s with pre-rotation turned off first: no later entry is accepted, including a raise to 1.1',
    async (method) => {
      const k1 = method === V1_1 ? await createMldsaKey('ML-DSA-44') : await createEd25519Key();
      const k2 = method === V1_1 ? await createMldsaKey('ML-DSA-44') : await createEd25519Key();
      const k3 = await createMldsaKey('ML-DSA-65');
      const genesis = await buildGenesis({
        parameters: { method, updateKeys: [k1.multikey], nextKeyHashes: [await deriveNextKeyHash(k2.multikey)] },
        signers: [k1.signer],
      });
      const stopped = await appendEntry({
        log: genesis,
        parameters: { updateKeys: [k2.multikey], nextKeyHashes: [] },
        signers: [k2.signer],
      });
      const log = await appendEntry({ log: stopped, parameters: { updateKeys: [] }, signers: [k2.signer] });
      await expect(resolveDIDFromLog(log)).resolves.toMatchObject({ meta: { updateKeys: [], prerotation: false } });

      const attempts: [Record<string, unknown>, Signer[]][] = [
        [{}, [k2.signer]],
        [{}, [k1.signer]],
        [{ updateKeys: [k2.multikey] }, [k2.signer]],
        [{ updateKeys: [k2.multikey], nextKeyHashes: [await deriveNextKeyHash(k3.multikey)] }, [k2.signer]],
        [{ method: V1_1, updateKeys: [k3.multikey] }, [k2.signer]],
        [{ method: V1_1, updateKeys: [k3.multikey] }, [k3.signer]],
      ];
      for (const [parameters, signers] of attempts) {
        const next = await appendEntry({ log, parameters, signers });
        await expect(resolveDIDFromLog(next)).rejects.toThrow(NOT_AUTHORIZED);
      }
    }
  );

  test.each([V1_0, V1_1])(
    '%s: an entry that sets updateKeys to [] and turns pre-rotation on hands authority to the committed key only',
    async (method) => {
      // Pre-rotation semantics: once nextKeyHashes is non-empty, the next
      // entry is authorized by the key it reveals, not by updateKeys. The
      // old key still cannot sign it.
      const k1 = method === V1_1 ? await createMldsaKey('ML-DSA-44') : await createEd25519Key();
      const k2 = method === V1_1 ? await createMldsaKey('ML-DSA-44') : await createEd25519Key();
      const genesis = await buildGenesis({ parameters: { method, updateKeys: [k1.multikey] }, signers: [k1.signer] });
      const log = await appendEntry({
        log: genesis,
        parameters: { updateKeys: [], nextKeyHashes: [await deriveNextKeyHash(k2.multikey)] },
        signers: [k1.signer],
      });

      // The old key revealing itself fails the hash commitment ...
      const revealsOldKey = await appendEntry({
        log,
        parameters: { updateKeys: [k1.multikey], nextKeyHashes: [] },
        signers: [k1.signer],
      });
      await expect(resolveDIDFromLog(revealsOldKey)).rejects.toThrow('Invalid update key');
      // ... and the old key signing for the committed key is not authorized.
      const signedByOldKey = await appendEntry({
        log,
        parameters: { updateKeys: [k2.multikey], nextKeyHashes: [] },
        signers: [k1.signer],
      });
      await expect(resolveDIDFromLog(signedByOldKey)).rejects.toThrow(NOT_AUTHORIZED);

      const byCommittedKey = await appendEntry({
        log,
        parameters: { updateKeys: [k2.multikey], nextKeyHashes: [] },
        signers: [k2.signer],
      });
      await expect(resolveDIDFromLog(byCommittedKey)).resolves.toMatchObject({
        meta: { updateKeys: [k2.multikey] },
      });
    }
  );
});

describe('decodeProofKey memo', () => {
  test('a repeated decode is not affected by changes to an earlier result', async () => {
    const key = await createMldsaKey();
    const first = decodeProofKey(key.multikey);
    const expected = first.keyBytes.slice();
    first.keyBytes.fill(0);

    const second = decodeProofKey(key.multikey);
    expect(second.suite).toBe(first.suite);
    expect(second.keyBytes).toEqual(expected);
  });
});
