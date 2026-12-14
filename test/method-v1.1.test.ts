import { describe, expect, test } from 'vitest';
import type { DIDLog } from '../src/interfaces.js';
import { deactivateDID, resolveDIDFromLog, updateDID } from '../src/method.js';
import { deriveNextKeyHash } from '../src/utils/crypto.js';
import {
  appendEntry,
  buildGenesis,
  createDIDWithKey as create,
  createEd25519Key,
  createMldsaKey,
  V1_0,
  V1_1,
} from './mldsa-helpers.js';
import { nextSecond } from './utils.js';

describe('did:webvh:1.1 method value', () => {
  test('the method constants', () => {
    expect(V1_0).toBe('did:webvh:1.0');
    expect(V1_1).toBe('did:webvh:1.1');
  });

  test('createDID writes did:webvh:1.0 by default and did:webvh:1.1 when asked', async () => {
    const ed = await createEd25519Key();
    expect((await create(ed)).log[0].parameters.method).toBe(V1_0);
    const created = await create(ed, { method: V1_1 });
    expect(created.log[0].parameters.method).toBe(V1_1);
    const resolved = await resolveDIDFromLog(created.log);
    expect(resolved.doc?.id).toBe(created.did);
  });

  test('createDID rejects another method value', async () => {
    const ed = await createEd25519Key();
    for (const method of ['did:webvh:1.2', 'did:webvh:0.5', 'did:vh:1.0']) {
      await expect(create(ed, { method }), method).rejects.toThrow(`'${method}' is not a supported method version.`);
    }
  });

  test('an Ed25519-only log under 1.1 resolves, and a later entry can repeat the value', async () => {
    const ed = await createEd25519Key();
    const created = await create(ed, { method: V1_1 });
    const log = await appendEntry({ log: created.log, parameters: { method: V1_1 }, signers: [ed.signer] });
    const resolved = await resolveDIDFromLog(log);
    expect(resolved.meta.versionId).toBe(log[1].versionId);
  });

  test('a later entry may raise 1.0 to 1.1, and one lowering 1.1 to 1.0 is rejected', async () => {
    const ed = await createEd25519Key();
    const created = await create(ed);
    const raised = await appendEntry({ log: created.log, parameters: { method: V1_1 }, signers: [ed.signer] });
    await expect(resolveDIDFromLog(raised)).resolves.toMatchObject({ meta: { versionId: raised[1].versionId } });

    const lowered = await appendEntry({ log: raised, parameters: { method: V1_0 }, signers: [ed.signer] });
    await expect(resolveDIDFromLog(lowered)).rejects.toThrow(
      `version '3' has unsupported or downgraded method '${V1_0}'; expected '${V1_1}'`
    );
  });

  test('updateDID raises the method version, and refuses to lower it', async () => {
    const ed = await createEd25519Key();
    const created = await create(ed);
    const raised = await updateDID({
      log: created.log,
      signer: ed.signer,
      method: V1_1,
      updated: nextSecond(created.log),
    });
    expect(raised.log[1].parameters.method).toBe(V1_1);

    // Passing the version in effect writes nothing.
    const same = await updateDID({ log: raised.log, signer: ed.signer, method: V1_1, updated: nextSecond(raised.log) });
    expect('method' in same.log[2].parameters).toBe(false);

    await expect(updateDID({ log: raised.log, signer: ed.signer, method: V1_0 })).rejects.toThrow(
      `Cannot change method from '${V1_1}' to the lower version '${V1_0}'`
    );
    await expect(updateDID({ log: raised.log, signer: ed.signer, method: 'did:webvh:2.0' })).rejects.toThrow(
      "'did:webvh:2.0' is not a supported method version."
    );
  });

  test('an undefined parameter is reported against the method version in effect', async () => {
    const ed = await createEd25519Key();
    const created = await create(ed, { method: V1_1 });
    const log = await appendEntry({ log: created.log, parameters: { foo: 1 }, signers: [ed.signer] });
    await expect(resolveDIDFromLog(log)).rejects.toThrow(
      "version '2' has unsupported parameter 'foo'; it is not defined by did:webvh:1.1"
    );
  });
});

describe('upgrading from 1.0 to 1.1 and rotating to ML-DSA keys', () => {
  test('without pre-rotation: the upgrading entry adds the ML-DSA key, the next entry is signed with it', async () => {
    const ed = await createEd25519Key();
    const ml = await createMldsaKey('ML-DSA-44');
    const created = await create(ed);

    // Under 1.0 an ML-DSA key cannot be added.
    await expect(
      updateDID({ log: created.log, signer: ed.signer, updateKeys: [ed.multikey, ml.multikey] })
    ).rejects.toThrow('Invalid updateKeys[1]: ML-DSA-44 keys are not permitted by did:webvh:1.0');

    const upgraded = await updateDID({
      log: created.log,
      signer: ed.signer,
      method: V1_1,
      updateKeys: [ed.multikey, ml.multikey],
      updated: nextSecond(created.log),
    });
    expect(upgraded.log[1].proof?.[0].cryptosuite).toBe('eddsa-jcs-2022');

    const rotated = await updateDID({
      log: upgraded.log,
      signer: ml.signer,
      updateKeys: [ml.multikey],
      updated: nextSecond(upgraded.log),
    });
    expect(rotated.log[2].proof?.[0].cryptosuite).toBe('mldsa44-jcs-2024');
    expect(rotated.log[2].proof?.[0].proofValue.startsWith('u')).toBe(true);

    const resolved = await resolveDIDFromLog(rotated.log);
    expect(resolved.meta.versionId).toBe(rotated.log[2].versionId);
    expect(resolved.meta.updateKeys).toEqual([ml.multikey]);
  });

  test('with pre-rotation: the upgrading entry commits to the ML-DSA key, the next entry reveals it', async () => {
    const ed1 = await createEd25519Key();
    const ed2 = await createEd25519Key();
    const ml = await createMldsaKey('ML-DSA-65');
    const ml2 = await createMldsaKey('ML-DSA-65');
    const created = await create(ed1, { nextKeyHashes: [await deriveNextKeyHash(ed2.multikey)] });

    const upgraded = await updateDID({
      log: created.log,
      signer: ed2.signer,
      method: V1_1,
      updateKeys: [ed2.multikey],
      nextKeyHashes: [await deriveNextKeyHash(ml.multikey)],
      updated: nextSecond(created.log),
    });
    const rotated = await updateDID({
      log: upgraded.log,
      signer: ml.signer,
      updateKeys: [ml.multikey],
      nextKeyHashes: [await deriveNextKeyHash(ml2.multikey)],
      updated: nextSecond(upgraded.log),
    });
    expect(rotated.log[2].proof?.[0].cryptosuite).toBe('mldsa65-jcs-2024');

    const resolved = await resolveDIDFromLog(rotated.log);
    expect(resolved.meta.versionId).toBe(rotated.log[2].versionId);
    expect(resolved.meta.prerotation).toBe(true);
  });

  test('historical version selectors resolve each side of the upgrade', async () => {
    const ed = await createEd25519Key();
    const ml = await createMldsaKey('ML-DSA-44');
    const created = await create(ed);
    const upgraded = await updateDID({
      log: created.log,
      signer: ed.signer,
      method: V1_1,
      updateKeys: [ml.multikey],
      updated: nextSecond(created.log),
    });
    const rotated = await updateDID({
      log: upgraded.log,
      signer: ml.signer,
      services: [{ id: '#svc', type: 'Example', serviceEndpoint: 'https://svc.example' }],
      updated: nextSecond(upgraded.log),
    });
    const { log } = rotated;

    for (const versionNumber of [1, 2, 3]) {
      const resolved = await resolveDIDFromLog(log, { versionNumber });
      expect(resolved.meta.versionId, String(versionNumber)).toBe(log[versionNumber - 1].versionId);
      expect(resolved.meta.error).toBeUndefined();
    }
    const byId = await resolveDIDFromLog(log, { versionId: log[1].versionId });
    expect(byId.meta.updateKeys).toEqual([ml.multikey]);
    const byTime = await resolveDIDFromLog(log, { versionTime: new Date(log[0].versionTime) });
    expect(byTime.meta.versionId).toBe(log[0].versionId);
  });
});

describe('post-quantum proofs cannot be dropped', () => {
  const pqLog = async () => {
    const ed = await createEd25519Key();
    const ml = await createMldsaKey('ML-DSA-65');
    const genesis = await buildGenesis({
      parameters: { method: V1_1, updateKeys: [ed.multikey, ml.multikey] },
      signers: [ed.signer, ml.signer],
    });
    return { ed, ml, genesis };
  };

  test('an entry with only an Ed25519 proof after one with a post-quantum proof is rejected', async () => {
    const { ed, ml, genesis } = await pqLog();
    await expect(resolveDIDFromLog(genesis)).resolves.toBeDefined();

    const dropped = await appendEntry({ log: genesis, parameters: {}, signers: [ed.signer] });
    await expect(resolveDIDFromLog(dropped)).rejects.toThrow(
      "version '2' has no post-quantum proof; every entry after one with a post-quantum proof must have one"
    );

    const kept = await appendEntry({ log: genesis, parameters: {}, signers: [ml.signer] });
    await expect(resolveDIDFromLog(kept)).resolves.toMatchObject({ meta: { versionId: kept[1].versionId } });
  });

  test('the earlier versions still resolve through a selector', async () => {
    const { ed, genesis } = await pqLog();
    const dropped = await appendEntry({ log: genesis, parameters: {}, signers: [ed.signer] });
    const first = await resolveDIDFromLog(dropped, { versionNumber: 1 });
    expect(first.meta.versionId).toBe(genesis[0].versionId);
    expect(first.meta.error).toBeUndefined();
  });

  test('updateDID and deactivateDID refuse an Ed25519 signer after a post-quantum proof', async () => {
    const ed = await createEd25519Key();
    const ml = await createMldsaKey('ML-DSA-44');
    const created = await create(ml, { method: V1_1, updateKeys: [ml.multikey, ed.multikey] });
    const message =
      /earlier entry has a post-quantum proof, so every later entry needs one, and the signer's key is Ed25519/;
    await expect(updateDID({ log: created.log, signer: ed.signer })).rejects.toThrow(message);
    await expect(deactivateDID({ log: created.log, signer: ed.signer })).rejects.toThrow(message);

    const deactivated = await deactivateDID({ log: created.log, signer: ml.signer });
    const resolved = await resolveDIDFromLog(deactivated.log);
    expect(resolved.meta.deactivated).toBe(true);
  });

  test('an Ed25519-only log under 1.1 is not affected', async () => {
    const ed = await createEd25519Key();
    const created = await create(ed, { method: V1_1 });
    const updated = await updateDID({ log: created.log, signer: ed.signer, updated: nextSecond(created.log) });
    await expect(resolveDIDFromLog(updated.log)).resolves.toBeDefined();
  });
});

describe('authoring under did:webvh:1.0 refuses ML-DSA early', () => {
  test('an ML-DSA signer, update key or witness', async () => {
    const ed = await createEd25519Key();
    const ml = await createMldsaKey('ML-DSA-44');
    await expect(create(ml, { updateKeys: [ed.multikey] })).rejects.toThrow(
      'The signer cannot sign this entry: ML-DSA-44 keys are not permitted by did:webvh:1.0; it permits Ed25519'
    );
    await expect(create(ed, { updateKeys: [ml.multikey] })).rejects.toThrow(
      'Invalid updateKeys[0]: ML-DSA-44 keys are not permitted by did:webvh:1.0'
    );
    await expect(create(ed, { witness: { threshold: 1, witnesses: [{ id: ml.did }] } })).rejects.toThrow(
      `Witness DID key type must be Ed25519 (multicodec 0xed01) under did:webvh:1.0: ${ml.did}`
    );
    const created = await create(ed);
    await expect(updateDID({ log: created.log, signer: ml.signer })).rejects.toThrow(
      'The signer cannot sign this entry: ML-DSA-44 keys are not permitted by did:webvh:1.0'
    );
  });

  test('ML-DSA-87 keys are refused under 1.0 and accepted under 1.1', async () => {
    const ed = await createEd25519Key();
    const ml87 = await createMldsaKey('ML-DSA-87');
    const witness = { threshold: 1, witnesses: [{ id: ml87.did }] };
    await expect(create(ml87, { updateKeys: [ed.multikey] })).rejects.toThrow(
      'The signer cannot sign this entry: ML-DSA-87 keys are not permitted by did:webvh:1.0; it permits Ed25519'
    );
    await expect(create(ed, { updateKeys: [ml87.multikey] })).rejects.toThrow(
      'Invalid updateKeys[0]: ML-DSA-87 keys are not permitted by did:webvh:1.0'
    );
    await expect(create(ed, { witness })).rejects.toThrow(
      `Witness DID key type must be Ed25519 (multicodec 0xed01) under did:webvh:1.0: ${ml87.did}`
    );

    // An ML-DSA-87 signer, update key and witness under 1.1.
    const created = await create(ml87, { method: V1_1, witness });
    expect(created.log[0].proof?.[0].cryptosuite).toBe('mldsa87-jcs-2024');
    expect(created.log[0].parameters.updateKeys).toEqual([ml87.multikey]);
    expect(created.log[0].parameters.witness).toEqual(witness);
    // An Ed25519 signer beside an ML-DSA-87 update key.
    const mixed = await create(ed, { method: V1_1, updateKeys: [ed.multikey, ml87.multikey] });
    await expect(resolveDIDFromLog(mixed.log)).resolves.toMatchObject({
      meta: { updateKeys: [ed.multikey, ml87.multikey] },
    });
  });

  test('a 1.0 log upgrades to 1.1 and reveals a pre-rotated ML-DSA-87 key', async () => {
    const ed = await createEd25519Key();
    const ml87 = await createMldsaKey('ML-DSA-87');
    const created = await create(ed);
    const upgraded = await updateDID({
      log: created.log,
      signer: ed.signer,
      method: V1_1,
      nextKeyHashes: [await deriveNextKeyHash(ml87.multikey)],
      updated: nextSecond(created.log),
    });
    const rotated = await updateDID({
      log: upgraded.log,
      signer: ml87.signer,
      updateKeys: [ml87.multikey],
      nextKeyHashes: [await deriveNextKeyHash(ml87.multikey)],
      updated: nextSecond(upgraded.log),
    });
    expect(rotated.log[2].proof?.[0].cryptosuite).toBe('mldsa87-jcs-2024');
    const resolved = await resolveDIDFromLog(rotated.log);
    expect(resolved.meta.updateKeys).toEqual([ml87.multikey]);
  });

  test('deriveNextKeyHash accepts ML-DSA-44, ML-DSA-65 and ML-DSA-87 keys in every form', async () => {
    for (const algorithm of ['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87'] as const) {
      const ml = await createMldsaKey(algorithm);
      const hash = await deriveNextKeyHash(ml.multikey);
      await expect(deriveNextKeyHash(ml.did)).resolves.toBe(hash);
      await expect(deriveNextKeyHash(`${ml.did}#${ml.multikey}`)).resolves.toBe(hash);
    }
  });
});

describe('a log whose genesis entry declares 1.0 with an ML-DSA proof', () => {
  test('is rejected', async () => {
    const ml = await createMldsaKey('ML-DSA-44');
    const log: DIDLog = await buildGenesis({
      parameters: { method: V1_0, updateKeys: [ml.multikey] },
      signers: [ml.signer],
    });
    await expect(resolveDIDFromLog(log)).rejects.toThrow(
      'Cryptosuite mldsa44-jcs-2024 is not permitted for this entry; permitted: eddsa-jcs-2022'
    );
  });
});

describe('authoring keeps a post-quantum key able to sign the next entry', () => {
  const NO_PQ_KEY = /would leave no post-quantum key in updateKeys/;
  const keys = async () => ({
    ed: await createEd25519Key(),
    ml: await createMldsaKey('ML-DSA-44'),
    ml2: await createMldsaKey('ML-DSA-65'),
  });

  test('an update after a post-quantum proof that drops every ML-DSA key is refused', async () => {
    const { ed, ml } = await keys();
    const created = await create(ml, { method: V1_1, updateKeys: [ml.multikey, ed.multikey] });
    await expect(updateDID({ log: created.log, signer: ml.signer, updateKeys: [ed.multikey] })).rejects.toThrow(
      NO_PQ_KEY
    );
  });

  test('the first ML-DSA-signed entry may not drop the ML-DSA keys either', async () => {
    const { ed, ml } = await keys();
    const created = await create(ed, { method: V1_1, updateKeys: [ed.multikey, ml.multikey] });
    await expect(updateDID({ log: created.log, signer: ml.signer, updateKeys: [ed.multikey] })).rejects.toThrow(
      NO_PQ_KEY
    );
    // Signed by Ed25519, the same change binds nothing.
    await expect(
      updateDID({ log: created.log, signer: ed.signer, updateKeys: [ed.multikey], updated: nextSecond(created.log) })
    ).resolves.toBeDefined();
  });

  test('a genesis entry signed by ML-DSA whose updateKeys hold no ML-DSA key is refused', async () => {
    const { ed, ml } = await keys();
    await expect(create(ml, { method: V1_1, updateKeys: [ed.multikey] })).rejects.toThrow(NO_PQ_KEY);
  });

  test('rotating to another ML-DSA key, keeping [ml, ed], inheriting keys and deactivating still work', async () => {
    const { ed, ml, ml2 } = await keys();
    const created = await create(ml, { method: V1_1, updateKeys: [ml.multikey, ed.multikey] });
    const inherited = await updateDID({ log: created.log, signer: ml.signer, updated: nextSecond(created.log) });
    const kept = await updateDID({
      log: inherited.log,
      signer: ml.signer,
      updateKeys: [ml.multikey, ed.multikey],
      updated: nextSecond(inherited.log),
    });
    const rotated = await updateDID({
      log: kept.log,
      signer: ml.signer,
      updateKeys: [ml2.multikey],
      updated: nextSecond(kept.log),
    });
    const deactivated = await deactivateDID({ log: rotated.log, signer: ml2.signer });
    expect(deactivated.log.at(-1)?.parameters.updateKeys).toEqual([]);
    const resolved = await resolveDIDFromLog(deactivated.log);
    expect(resolved.meta.deactivated).toBe(true);
  });

  test('an update that empties updateKeys is exempt, since no later entry can be signed', async () => {
    const { ml } = await keys();
    const created = await create(ml, { method: V1_1 });
    const emptied = await updateDID({
      log: created.log,
      signer: ml.signer,
      updateKeys: [],
      updated: nextSecond(created.log),
    });
    expect(emptied.log[1].parameters.updateKeys).toEqual([]);
  });

  test('with pre-rotation after the entry only hashes are committed, so the commitment is not checked', async () => {
    const { ed, ml } = await keys();
    // Committing only to an Ed25519 key is accepted here ...
    const created = await create(ml, { method: V1_1, nextKeyHashes: [await deriveNextKeyHash(ed.multikey)] });
    // ... and the next entry, which that key would have to sign, is refused.
    await expect(
      updateDID({
        log: created.log,
        signer: ed.signer,
        updateKeys: [ed.multikey],
        nextKeyHashes: [await deriveNextKeyHash(ed.multikey)],
      })
    ).rejects.toThrow('earlier entry has a post-quantum proof');
  });

  test('turning pre-rotation on is not checked; turning it off checks the revealed keys', async () => {
    const { ed, ml, ml2 } = await keys();
    const created = await create(ml, { method: V1_1 });
    // Turning it on: the next entry is authorized by keys it reveals.
    const on = await updateDID({
      log: created.log,
      signer: ml.signer,
      updateKeys: [ed.multikey],
      nextKeyHashes: [await deriveNextKeyHash(ml2.multikey), await deriveNextKeyHash(ed.multikey)],
      updated: nextSecond(created.log),
    });

    // Turning it off: the revealed keys authorize the entry after it.
    await expect(
      updateDID({ log: on.log, signer: ml2.signer, updateKeys: [ed.multikey], nextKeyHashes: [] })
    ).rejects.toThrow(NO_PQ_KEY);
    const off = await updateDID({
      log: on.log,
      signer: ml2.signer,
      updateKeys: [ml2.multikey, ed.multikey],
      nextKeyHashes: [],
      updated: nextSecond(on.log),
    });
    await expect(resolveDIDFromLog(off.log)).resolves.toMatchObject({ meta: { prerotation: false } });
  });
});

describe('keys revealed under pre-rotation must be permitted by the method version', () => {
  test('a did:webvh:1.0 log cannot reveal an ML-DSA key; the same log under 1.1 can', async () => {
    const ed = await createEd25519Key();
    const ed2 = await createEd25519Key();
    const ml = await createMldsaKey('ML-DSA-44');
    const nextKeyHashes = [await deriveNextKeyHash(ed2.multikey), await deriveNextKeyHash(ml.multikey)];

    for (const method of [V1_0, V1_1]) {
      const genesis = await buildGenesis({
        parameters: { method, updateKeys: [ed.multikey], nextKeyHashes },
        signers: [ed.signer],
      });
      const log = await appendEntry({
        log: genesis,
        parameters: { updateKeys: [ed2.multikey, ml.multikey] },
        signers: [ed2.signer],
      });
      if (method === V1_0) {
        await expect(resolveDIDFromLog(log), method).rejects.toThrow(
          'Invalid next key: ML-DSA-44 keys are not permitted by did:webvh:1.0'
        );
      } else {
        await expect(resolveDIDFromLog(log), method).resolves.toMatchObject({
          meta: { updateKeys: [ed2.multikey, ml.multikey] },
        });
      }
    }
  });
});

describe('update keys must be permitted by the method version without pre-rotation', () => {
  test('a did:webvh:1.0 first entry cannot list an ML-DSA key; a 1.1 one can', async () => {
    const ed = await createEd25519Key();
    const ml = await createMldsaKey('ML-DSA-44');

    for (const method of [V1_0, V1_1]) {
      const log = await buildGenesis({
        parameters: { method, updateKeys: [ed.multikey, ml.multikey] },
        signers: [ed.signer],
      });
      if (method === V1_0) {
        await expect(resolveDIDFromLog(log), method).rejects.toThrow(
          'ML-DSA-44 keys are not permitted by did:webvh:1.0'
        );
      } else {
        await expect(resolveDIDFromLog(log), method).resolves.toMatchObject({
          meta: { updateKeys: [ed.multikey, ml.multikey] },
        });
      }
    }
  });

  test('a later 1.0 entry cannot add an ML-DSA key; the entry that raises to 1.1 can', async () => {
    const ed = await createEd25519Key();
    const ml = await createMldsaKey('ML-DSA-44');
    const created = await create(ed);
    const updateKeys = [ed.multikey, ml.multikey];

    const added = await appendEntry({ log: created.log, parameters: { updateKeys }, signers: [ed.signer] });
    await expect(resolveDIDFromLog(added)).rejects.toThrow('ML-DSA-44 keys are not permitted by did:webvh:1.0');

    const raised = await appendEntry({
      log: created.log,
      parameters: { method: V1_1, updateKeys },
      signers: [ed.signer],
    });
    await expect(resolveDIDFromLog(raised)).resolves.toMatchObject({ meta: { updateKeys } });
  });
});
