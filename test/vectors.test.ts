import { readFileSync } from 'node:fs';
import { describe, expect, test } from 'vitest';
import type { DIDLog, WitnessProofFileEntry } from '../src/interfaces.js';
import { resolveDIDFromLog } from '../src/method.js';
import { readLogFromString } from '../src/utils.js';
import * as vh from '../src/vh.js';

// Fixed logs written once by `test/vectors/generate.ts` (not run by the tests).

function readVector(name: string) {
  const file = (path: string) => readFileSync(new URL(`./vectors/${name}/${path}`, import.meta.url), 'utf8');
  const log: DIDLog = readLogFromString(file('did.jsonl'));
  const expected = JSON.parse(file('expected.json'));
  let witnessProofs: WitnessProofFileEntry[] | undefined;
  try {
    witnessProofs = JSON.parse(file('did-witness.json'));
  } catch {
    witnessProofs = undefined;
  }
  return { log, expected, witnessProofs };
}

/** Each entry's `method` parameter, proof cryptosuites and proof verification method fragments. */
function describeEntries(log: DIDLog) {
  return log.map((entry) => ({
    method: entry.parameters.method,
    proofs: (entry.proof ?? []).map((proof) => ({
      cryptosuite: proof.cryptosuite,
      fragment: proof.verificationMethod.split('#')[1],
      encoding: proof.proofValue[0],
    })),
  }));
}

const signedBy = (cryptosuite: string) => {
  const fragment = cryptosuite === 'eddsa-jcs-2022' ? expect.stringMatching(/^z6Mk/) : 'vm';
  const encoding = cryptosuite === 'eddsa-jcs-2022' ? 'z' : 'u';
  return [{ cryptosuite, fragment, encoding }];
};

describe('committed did:webvh test vectors', () => {
  test.each([
    ['v1.1-mldsa44', 'mldsa44-jcs-2024', 'ukC'],
    ['v1.1-mldsa65', 'mldsa65-jcs-2024', 'ukS'],
  ])('%s resolves to its document and key metadata', async (name, cryptosuite, keyPrefix) => {
    const { log, expected } = readVector(name);
    expect(describeEntries(log)).toEqual([
      { method: 'did:webvh:1.1', proofs: signedBy(cryptosuite) },
      { method: undefined, proofs: signedBy(cryptosuite) },
    ]);

    const resolved = await resolveDIDFromLog(log, { network: 'none' });
    expect(resolved.did).toBe(expected.did);
    expect(resolved.doc).toEqual(expected.document);
    expect(resolved.meta).toMatchObject(expected.meta);
    expect(resolved.meta.updateKeys).toHaveLength(1);
    expect(resolved.meta.updateKeys[0].startsWith(keyPrefix)).toBe(true);
    expect(resolved.doc?.verificationMethod?.[0].publicKeyMultibase).toBe(resolved.meta.updateKeys[0]);
  });

  test('v1.0-to-v1.1 resolves, with the ML-DSA entry after the upgrade', async () => {
    const { log, expected } = readVector('v1.0-to-v1.1');
    expect(describeEntries(log)).toEqual([
      { method: 'did:webvh:1.0', proofs: signedBy('eddsa-jcs-2022') },
      { method: 'did:webvh:1.1', proofs: signedBy('eddsa-jcs-2022') },
      { method: undefined, proofs: signedBy('mldsa44-jcs-2024') },
    ]);

    const resolved = await resolveDIDFromLog(log, { network: 'none' });
    expect(resolved.did).toBe(expected.did);
    expect(resolved.doc).toEqual(expected.document);
    expect(resolved.meta).toMatchObject(expected.meta);
    expect(resolved.meta.updateKeys).toEqual([
      log[2].proof?.[0].verificationMethod.split('#')[0].slice('did:key:'.length),
    ]);

    // The upgrading entry's keys: the Ed25519 key that signed it and the ML-DSA key that signs next.
    const upgraded = await resolveDIDFromLog(log, { network: 'none', versionNumber: 2 });
    expect(upgraded.meta.updateKeys).toHaveLength(2);
    expect(upgraded.meta.updateKeys[0].startsWith('z6Mk')).toBe(true);
    expect(upgraded.meta.updateKeys[1]).toBe(resolved.meta.updateKeys[0]);
  });

  test('v1.1-mldsa-witness resolves with its witness proof file, and not without it', async () => {
    const { log, expected, witnessProofs } = readVector('v1.1-mldsa-witness');
    expect(describeEntries(log)).toEqual([{ method: 'did:webvh:1.1', proofs: signedBy('mldsa44-jcs-2024') }]);
    expect(witnessProofs).toHaveLength(1);
    const [witnessProof] = witnessProofs![0].proof;
    expect(witnessProofs![0].versionId).toBe(log[0].versionId);
    expect(witnessProof.cryptosuite).toBe('mldsa65-jcs-2024');
    expect(witnessProof.verificationMethod).toBe(`${expected.meta.witness.witnesses[0].id}#vm`);

    const resolved = await resolveDIDFromLog(log, { network: 'none', witnessProofs });
    expect(resolved.did).toBe(expected.did);
    expect(resolved.doc).toEqual(expected.document);
    expect(resolved.meta).toMatchObject(expected.meta);
    expect(resolved.meta.witness?.threshold).toBe(1);

    await expect(resolveDIDFromLog(log, { network: 'none', witnessProofs: [] })).rejects.toThrow(
      `Witness threshold not met for version ${log[0].versionId}: got 0, need 1`
    );
  });
});

describe('committed did:vh test vectors', () => {
  const resolveOptions = { network: 'none' as const };

  test('vh-mldsa44 resolves to its document and key metadata', async () => {
    const { log, expected } = readVector('vh-mldsa44');
    expect(describeEntries(log)).toEqual([
      { method: 'did:vh:1.0', proofs: signedBy('mldsa44-jcs-2024') },
      { method: undefined, proofs: signedBy('mldsa44-jcs-2024') },
    ]);

    const resolved = await vh.resolveDIDFromLog(log, resolveOptions);
    expect(resolved.did).toBe(expected.did);
    expect(resolved.did.startsWith('did:vh:')).toBe(true);
    expect(resolved.doc).toEqual(expected.document);
    expect(resolved.meta).toMatchObject(expected.meta);
    expect(resolved.meta.updateKeys).toHaveLength(1);
    expect(resolved.meta.updateKeys[0].startsWith('ukC')).toBe(true);

    const viaDid = await vh.resolveDID(expected.did, { didLog: log, network: 'none' });
    expect(viaDid.didResolutionMetadata.error).toBeUndefined();
    expect(viaDid.didDocument).toEqual(expected.document);
  });

  test('vh-ed25519-to-mldsa resolves, with the rotation to ML-DSA and an ML-DSA entry after it', async () => {
    const { log, expected } = readVector('vh-ed25519-to-mldsa');
    expect(describeEntries(log)).toEqual([
      { method: 'did:vh:1.0', proofs: signedBy('eddsa-jcs-2022') },
      { method: undefined, proofs: signedBy('eddsa-jcs-2022') },
      { method: undefined, proofs: signedBy('mldsa44-jcs-2024') },
    ]);

    const resolved = await vh.resolveDIDFromLog(log, resolveOptions);
    expect(resolved.did).toBe(expected.did);
    expect(resolved.doc).toEqual(expected.document);
    expect(resolved.meta).toMatchObject(expected.meta);

    const first = await vh.resolveDIDFromLog(log, { ...resolveOptions, versionNumber: 1 });
    expect(first.meta.updateKeys[0].startsWith('z6Mk')).toBe(true);
    expect(resolved.meta.updateKeys).toHaveLength(1);
    expect(resolved.meta.updateKeys[0].startsWith('ukC')).toBe(true);
  });

  test('vh-mldsa-witness resolves with its witness proof file, and not without it', async () => {
    const { log, expected, witnessProofs } = readVector('vh-mldsa-witness');
    expect(describeEntries(log)).toEqual([{ method: 'did:vh:1.0', proofs: signedBy('mldsa44-jcs-2024') }]);
    expect(witnessProofs).toHaveLength(1);
    const [witnessProof] = witnessProofs![0].proof;
    expect(witnessProofs![0].versionId).toBe(log[0].versionId);
    expect(witnessProof.cryptosuite).toBe('mldsa65-jcs-2024');
    expect(witnessProof.verificationMethod).toBe(`${expected.meta.witness.witnesses[0].id}#vm`);

    const resolved = await vh.resolveDIDFromLog(log, { ...resolveOptions, witnessProofs });
    expect(resolved.did).toBe(expected.did);
    expect(resolved.doc).toEqual(expected.document);
    expect(resolved.meta).toMatchObject(expected.meta);
    expect(resolved.meta.witness?.threshold).toBe(1);

    await expect(vh.resolveDIDFromLog(log, { ...resolveOptions, witnessProofs: [] })).rejects.toThrow(
      `Witness threshold not met for version ${log[0].versionId}: got 0, need 1`
    );
  });
});
