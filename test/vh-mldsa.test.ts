import { describe, expect, test } from 'vitest';
import { signDataIntegrityProof } from '../src/cryptography.js';
import { decodeProofKey } from '../src/cryptosuites.js';
import type { DataIntegrityProofTemplate, Signer } from '../src/interfaces.js';
import { deriveNextKeyHash } from '../src/utils/crypto.js';
import { createDID, deactivateDID, resolveDID, resolveDIDFromLog, updateDID } from '../src/vh.js';
import { createDidVhDriver } from '../src/vh-driver.js';
import {
  appendEntry,
  buildGenesis,
  createEd25519Key,
  createMldsaKey,
  type MldsaAlgorithm,
  type TestKey,
  withVerificationMethodId,
} from './mldsa-helpers.js';
import { nextSecond } from './utils.js';

const VH_1_0 = 'did:vh:1.0';
const ALGORITHMS = ['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87'] as const satisfies readonly MldsaAlgorithm[];
const SUITES: Record<MldsaAlgorithm, string> = {
  'ML-DSA-44': 'mldsa44-jcs-2024',
  'ML-DSA-65': 'mldsa65-jcs-2024',
  'ML-DSA-87': 'mldsa87-jcs-2024',
};

/** A did:vh DID created with the API, signed by `key`. */
const create = (key: TestKey, overrides: Partial<Parameters<typeof createDID>[0]> = {}) =>
  createDID({
    signer: key.signer,
    updateKeys: [key.multikey],
    verificationMethods: [{ ...key.vm, purpose: 'authentication' }],
    created: '2026-01-01T00:00:00Z',
    ...overrides,
  });

/**
 * A witness proof by `key` over `versionId`, with the suite of the key's type,
 * naming `did:key:<multikey>#vm`. (`signWitnessProofEntry` validates under the
 * did:webvh profile, so it cannot judge a did:vh candidate.)
 */
async function witnessProof(key: TestKey, versionId: string) {
  const template: DataIntegrityProofTemplate = {
    type: 'DataIntegrityProof',
    cryptosuite: decodeProofKey(key.multikey).suite.name,
    verificationMethod: key.signer.getVerificationMethodId(),
    created: '2026-01-01T00:00:00Z',
    proofPurpose: 'assertionMethod',
  };
  return signDataIntegrityProof({ versionId }, template, key.signer);
}

const rmeta = (result: Awaited<ReturnType<typeof resolveDID>>) =>
  result.didResolutionMetadata as { error?: string; message?: string; warnings?: { code: string; message: string }[] };

describe('did:vh:1.0 method value', () => {
  test('createDID writes did:vh:1.0 for every key type, and refuses another method value', async () => {
    const ed = await createEd25519Key();
    const ml = await createMldsaKey('ML-DSA-44');
    for (const key of [ed, ml]) {
      const created = await create(key);
      expect(created.log[0].parameters.method).toBe(VH_1_0);
      const resolved = await resolveDIDFromLog(created.log);
      expect(resolved.doc?.id).toBe(created.did);
    }
    for (const method of ['did:vh:1.1', 'did:vh:1.2', 'did:vh:2.0', 'did:webvh:1.0', 'did:webvh:1.1']) {
      await expect(create(ed, { method }), method).rejects.toThrow(`'${method}' is not a supported method version.`);
    }
  });

  test('a log declaring did:vh:1.1 or a newer value is featureNotSupported', async () => {
    const ed = await createEd25519Key();
    const created = await create(ed);
    for (const method of ['did:vh:1.1', 'did:vh:1.2', 'did:vh:2.0']) {
      const log = await appendEntry({ log: created.log, parameters: { method }, signers: [ed.signer] });
      const result = await resolveDID(created.did, { didLog: log });
      expect(rmeta(result).error, method).toBe('featureNotSupported');
    }
  });
});

describe.each(ALGORITHMS)('did:vh:1.0 signed by %s', (algorithm) => {
  test('createDID, resolveDID, resolveDIDFromLog, updateDID and deactivateDID', async () => {
    const ml = await createMldsaKey(algorithm);
    const created = await create(ml);
    expect(created.log[0].parameters.method).toBe(VH_1_0);
    expect(created.log[0].proof?.[0].cryptosuite).toBe(SUITES[algorithm]);
    expect(created.log[0].proof?.[0].verificationMethod).toBe(`${ml.did}#vm`);
    expect(created.did).toMatch(/^did:vh:/);

    const fromLog = await resolveDIDFromLog(created.log);
    expect(fromLog.doc).toEqual(created.doc);

    const updated = await updateDID({
      log: created.log,
      signer: ml.signer,
      services: [{ id: '#svc', type: 'Example', serviceEndpoint: 'https://svc.example' }],
      updated: nextSecond(created.log),
    });
    expect(updated.log[1].proof?.[0].cryptosuite).toBe(SUITES[algorithm]);
    expect('method' in updated.log[1].parameters).toBe(false);

    const resolved = await resolveDID(created.did, { didLog: updated.log });
    expect(rmeta(resolved).error).toBeUndefined();
    expect(resolved.didDocument?.id).toBe(created.did);
    expect(resolved.didDocument?.service).toHaveLength(1);

    const deactivated = await deactivateDID({ log: updated.log, signer: ml.signer });
    expect(deactivated.log[2].proof?.[0].cryptosuite).toBe(SUITES[algorithm]);
    const dead = await resolveDID(created.did, { didLog: deactivated.log });
    expect(rmeta(dead).error).toBeUndefined();
    expect(dead.didDocument).toBeNull();
    expect((await resolveDIDFromLog(deactivated.log)).meta.deactivated).toBe(true);
  });
});

describe('rotating an Ed25519 did:vh DID to an ML-DSA key', () => {
  test('a plain update lists the ML-DSA key, which then signs', async () => {
    const ed = await createEd25519Key();
    const ml = await createMldsaKey('ML-DSA-44');
    const created = await create(ed);
    const rotated = await updateDID({
      log: created.log,
      signer: ed.signer,
      updateKeys: [ml.multikey],
      updated: nextSecond(created.log),
    });
    expect(rotated.log[1].proof?.[0].cryptosuite).toBe('eddsa-jcs-2022');
    expect('method' in rotated.log[1].parameters).toBe(false);

    const signed = await updateDID({
      log: rotated.log,
      signer: ml.signer,
      services: [{ id: '#svc', type: 'Example', serviceEndpoint: 'https://svc.example' }],
      updated: nextSecond(rotated.log),
    });
    expect(signed.log[2].proof?.[0].cryptosuite).toBe('mldsa44-jcs-2024');
    const resolved = await resolveDIDFromLog(signed.log);
    expect(resolved.meta.updateKeys).toEqual([ml.multikey]);
    expect(resolved.doc?.service).toHaveLength(1);
  });

  test('createDID accepts an ML-DSA update key behind an Ed25519 signer', async () => {
    const ed = await createEd25519Key();
    const ml = await createMldsaKey('ML-DSA-65');
    const created = await create(ed, { updateKeys: [ed.multikey, ml.multikey] });
    const resolved = await resolveDIDFromLog(created.log);
    expect(resolved.meta.updateKeys).toEqual([ed.multikey, ml.multikey]);
  });
});

describe('did:vh proof rules', () => {
  const pqLog = async () => {
    const ed = await createEd25519Key();
    const ml = await createMldsaKey('ML-DSA-65');
    const genesis = await buildGenesis({
      method: 'vh',
      parameters: { method: VH_1_0, updateKeys: [ed.multikey, ml.multikey] },
      signers: [ed.signer, ml.signer],
    });
    return { ed, ml, genesis };
  };

  test('an Ed25519-only entry after a post-quantum proof is rejected on resolution', async () => {
    const { ed, ml, genesis } = await pqLog();
    await expect(resolveDIDFromLog(genesis)).resolves.toBeDefined();
    const dropped = await appendEntry({ log: genesis, parameters: {}, signers: [ed.signer] });
    await expect(resolveDIDFromLog(dropped)).rejects.toThrow(
      "version '2' has no post-quantum proof; every entry after one with a post-quantum proof must have one"
    );
    // With no selector, resolveDID answers from the last valid entry and warns.
    const did = genesis[0].state.id as string;
    const latest = await resolveDID(did, { didLog: dropped });
    expect(rmeta(latest).error).toBeUndefined();
    expect(latest.didDocument?.id).toBe(did);
    expect(latest.didDocumentMetadata?.versionId).toBe(genesis[0].versionId);
    expect(rmeta(latest).warnings?.[0].code).toBe('invalid-entries');
    const atRejected = await resolveDID(did, { didLog: dropped, versionNumber: 2 });
    expect(rmeta(atRejected).error).toBe('invalidDid');
    expect(atRejected.didDocument).toBeNull();

    const kept = await appendEntry({ log: genesis, parameters: {}, signers: [ml.signer] });
    await expect(resolveDIDFromLog(kept)).resolves.toMatchObject({ meta: { versionId: kept[1].versionId } });
  });

  test('updateDID and deactivateDID refuse an Ed25519 signer after a post-quantum proof', async () => {
    const ed = await createEd25519Key();
    const ml = await createMldsaKey('ML-DSA-44');
    const created = await create(ml, { updateKeys: [ml.multikey, ed.multikey] });
    const message =
      /earlier entry has a post-quantum proof, so every later entry needs one, and the signer's key is Ed25519/;
    await expect(updateDID({ log: created.log, signer: ed.signer })).rejects.toThrow(message);
    await expect(deactivateDID({ log: created.log, signer: ed.signer })).rejects.toThrow(message);
  });

  test('a key may not sign two proofs of one entry, whatever its type or id form', async () => {
    const ml = await createMldsaKey('ML-DSA-44');
    const twice = await buildGenesis({
      method: 'vh',
      parameters: { method: VH_1_0, updateKeys: [ml.multikey] },
      signers: [ml.signer, ml.signer],
    });
    await expect(resolveDIDFromLog(twice)).rejects.toThrow(`Key ${ml.did}#vm signs more than one proof of the entry.`);

    const longForm: Signer = withVerificationMethodId(ml.signer, `${ml.did}#${ml.multikey}`);
    const bothForms = await buildGenesis({
      method: 'vh',
      parameters: { method: VH_1_0, updateKeys: [ml.multikey] },
      signers: [ml.signer, longForm],
    });
    await expect(resolveDIDFromLog(bothForms)).rejects.toThrow('signs more than one proof of the entry.');

    const ed = await createEd25519Key();
    const edTwice = await buildGenesis({
      method: 'vh',
      parameters: { method: VH_1_0, updateKeys: [ed.multikey] },
      signers: [ed.signer, ed.signer],
    });
    await expect(resolveDIDFromLog(edTwice)).rejects.toThrow('signs more than one proof of the entry.');
  });

  test('a suite that does not match the key type is rejected', async () => {
    const ml = await createMldsaKey('ML-DSA-44');
    const ed = await createEd25519Key();
    const cases: [TestKey, 'mldsa65-jcs-2024' | 'mldsa44-jcs-2024'][] = [
      [ml, 'mldsa65-jcs-2024'],
      [ed, 'mldsa44-jcs-2024'],
    ];
    for (const [key, cryptosuite] of cases) {
      const log = await buildGenesis({
        method: 'vh',
        parameters: { method: VH_1_0, updateKeys: [key.multikey] },
        signers: [key.signer],
        cryptosuite,
      });
      await expect(resolveDIDFromLog(log), `${key.multikey.slice(0, 6)} ${cryptosuite}`).rejects.toThrow();
    }
  });
});

describe('did:vh ML-DSA witnesses', () => {
  test('a threshold met by #vm witness proofs resolves, and an unmet one is reported', async () => {
    const ml = await createMldsaKey('ML-DSA-44');
    const w44 = await createMldsaKey('ML-DSA-44');
    const w87 = await createMldsaKey('ML-DSA-87');
    const created = await create(ml, {
      witness: { threshold: 2, witnesses: [{ id: w44.did }, { id: w87.did }] },
    });
    const versionId = created.log[0].versionId;
    const first = await witnessProof(w44, versionId);
    const second = await witnessProof(w87, versionId);
    expect(first.cryptosuite).toBe('mldsa44-jcs-2024');
    expect(first.verificationMethod).toBe(`${w44.did}#vm`);
    expect(second.cryptosuite).toBe('mldsa87-jcs-2024');

    const resolved = await resolveDIDFromLog(created.log, {
      witnessProofs: [{ versionId, proof: [first, second] }],
    });
    expect(resolved.meta.witness?.threshold).toBe(2);
    await expect(resolveDIDFromLog(created.log, { witnessProofs: [{ versionId, proof: [first] }] })).rejects.toThrow(
      `Witness threshold not met for version ${versionId}: got 1, need 2`
    );
  });

  test('an update may set an ML-DSA witness list on an Ed25519 DID', async () => {
    const ed = await createEd25519Key();
    const w = await createMldsaKey('ML-DSA-65');
    const created = await create(ed);
    const updated = await updateDID({
      log: created.log,
      signer: ed.signer,
      witness: { threshold: 1, witnesses: [{ id: w.did }] },
      updated: nextSecond(created.log),
    });
    const versionId = updated.log[1].versionId;
    const proof = { versionId, proof: [await witnessProof(w, versionId)] };
    await expect(resolveDIDFromLog(updated.log, { witnessProofs: [proof] })).resolves.toMatchObject({
      meta: { versionId },
    });
    await expect(resolveDIDFromLog(updated.log, { witnessProofs: [] })).rejects.toThrow(
      `Witness threshold not met for version ${versionId}: got 0, need 1`
    );
  });
});

describe('did:vh rules with ML-DSA keys', () => {
  test('versionTime must be whole seconds', async () => {
    const ml = await createMldsaKey('ML-DSA-44');
    const created = await create(ml);
    const base = Math.floor(Date.parse(created.log[0].versionTime) / 1000) * 1000;
    const versionTime = new Date(base + 1500).toISOString();
    const log = await appendEntry({ log: created.log, parameters: {}, signers: [ml.signer], versionTime });
    await expect(resolveDIDFromLog(log)).rejects.toThrow(/whole|second|fraction/i);
    const atRefused = await resolveDID(created.did, { didLog: log, versionNumber: 2 });
    expect(rmeta(atRefused).error).toBe('invalidDid');
  });

  test('portable and null parameters are refused', async () => {
    const ml = await createMldsaKey('ML-DSA-44');
    const created = await create(ml);
    for (const parameters of [{ portable: false }, { watchers: null }]) {
      const log = await appendEntry({ log: created.log, parameters, signers: [ml.signer] });
      await expect(resolveDIDFromLog(log), JSON.stringify(parameters)).rejects.toThrow();
    }
    expect('portable' in created.log[0].parameters).toBe(false);
  });

  test('pre-rotation with ML-DSA keys requires nextKeyHashes on every entry while active', async () => {
    const ml1 = await createMldsaKey('ML-DSA-44');
    const ml2 = await createMldsaKey('ML-DSA-65');
    const ml3 = await createMldsaKey('ML-DSA-87');
    const created = await create(ml1, { nextKeyHashes: [await deriveNextKeyHash(ml2.multikey)] });

    await expect(
      updateDID({
        log: created.log,
        signer: ml2.signer,
        updateKeys: [ml2.multikey],
        updated: nextSecond(created.log),
      })
    ).rejects.toThrow(/nextKeyHashes/);

    const rotated = await updateDID({
      log: created.log,
      signer: ml2.signer,
      updateKeys: [ml2.multikey],
      nextKeyHashes: [await deriveNextKeyHash(ml3.multikey)],
      updated: nextSecond(created.log),
    });
    expect(rotated.log[1].proof?.[0].cryptosuite).toBe('mldsa65-jcs-2024');
    const resolved = await resolveDIDFromLog(rotated.log);
    expect(resolved.meta.prerotation).toBe(true);
    expect(resolved.meta.updateKeys).toEqual([ml2.multikey]);

    // A hand-built entry without nextKeyHashes fails resolution.
    const omitted = await appendEntry({
      log: created.log,
      parameters: { updateKeys: [ml2.multikey] },
      signers: [ml2.signer],
    });
    await expect(resolveDIDFromLog(omitted)).rejects.toThrow(/nextKeyHashes/);

    // A key that was not committed to cannot sign.
    const wrongKey = await appendEntry({
      log: created.log,
      parameters: { updateKeys: [ml3.multikey], nextKeyHashes: [await deriveNextKeyHash(ml3.multikey)] },
      signers: [ml3.signer],
    });
    await expect(resolveDIDFromLog(wrongKey)).rejects.toThrow();
  });
});

describe('did:vh driver with an ML-DSA log', () => {
  test.each(ALGORITHMS)('get() resolves an %s log from loadLog', async (algorithm) => {
    const ml = await createMldsaKey(algorithm);
    const created = await create(ml);
    const updated = await updateDID({
      log: created.log,
      signer: ml.signer,
      services: [{ id: '#svc', type: 'Example', serviceEndpoint: 'https://svc.example' }],
      updated: nextSecond(created.log),
    });
    const driver = createDidVhDriver({
      loadLog: async (asked: { did: string }) => (asked.did === created.did ? { didLog: updated.log } : undefined),
      network: 'none',
    });
    const doc = await driver.get({ did: created.did });
    expect(doc.id).toBe(created.did);
    expect(doc.service).toHaveLength(1);

    const result = await driver.resolveDID({ did: created.did });
    expect(result.didResolutionMetadata.error).toBeUndefined();
  });
});
