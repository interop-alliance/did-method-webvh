/**
 * Writes the committed did:webvh and did:vh test vectors in this directory:
 *
 * - `v1.1-mldsa44/`: a did:webvh:1.1 log signed with an ML-DSA-44 key.
 * - `v1.1-mldsa65/`: the same with an ML-DSA-65 key.
 * - `v1.0-to-v1.1/`: a did:webvh:1.0 log raised to 1.1 by an Ed25519-signed
 *   entry, followed by an ML-DSA-44-signed entry.
 * - `v1.1-mldsa-witness/`: a did:webvh:1.1 log with an ML-DSA-65 witness, and
 *   its `did-witness.json`.
 * - `vh-mldsa44/`: a did:vh:1.0 log signed with an ML-DSA-44 key, with an
 *   update.
 * - `vh-ed25519-to-mldsa/`: a did:vh:1.0 log with an Ed25519 genesis, then a
 *   rotation of `updateKeys` to an ML-DSA-44 key, then an entry signed by it.
 * - `vh-mldsa-witness/`: a did:vh:1.0 log with an ML-DSA-65 witness, and its
 *   `did-witness.json`.
 *
 * did:vh:1.0 carries the did:webvh 1.1 rules, so it has no `1.1` of its own.
 *
 * Each directory holds `did.jsonl` (and `did-witness.json` where a witness
 * is configured) plus `expected.json`, the document and metadata the writer
 * produced for the last entry. `test/vectors.test.ts` resolves each log and
 * compares the result with `expected.json`. The tests do not run this
 * script.
 *
 * ML-DSA signing is hedged, so every run writes different signatures. The
 * keys are generated for one run and their secrets are not kept, so a vector
 * cannot be extended, only regenerated:
 *
 *   npx tsx test/vectors/generate.ts
 */
import { mkdirSync, writeFileSync } from 'node:fs';
import type { DIDLog, DIDResolutionMeta, VerificationMethod, WitnessProofFileEntry } from '../../src/interfaces.js';
import { createDID, updateDID } from '../../src/method.js';
import { logToJsonlString } from '../../src/utils.js';
import * as vh from '../../src/vh.js';
import { createWitnessProof } from '../../src/witness.js';
import { signWitnessProofEntry } from '../../src/witness-signing.js';
import { createEd25519Key, createMldsaKey } from '../mldsa-helpers.js';

const ADDRESS = 'example.com';
const T0 = '2026-12-01T00:00:00Z';
const T1 = '2026-12-01T00:01:00Z';
const T2 = '2026-12-01T00:02:00Z';

/** A public Multikey verification method. `did` defaults to the `{DID}` placeholder `createDID` fills in. */
function verificationMethod(multikey: string, fragment: string, did = '{DID}'): VerificationMethod {
  return { id: `${did}#${fragment}`, type: 'Multikey', controller: did, publicKeyMultibase: multikey };
}

function writeVector(
  name: string,
  {
    log,
    doc,
    meta,
    witnessProofs,
  }: { log: DIDLog; doc: unknown; meta: DIDResolutionMeta; witnessProofs?: WitnessProofFileEntry[] }
): void {
  const directory = new URL(`./${name}/`, import.meta.url);
  mkdirSync(directory, { recursive: true });
  writeFileSync(new URL('did.jsonl', directory), `${logToJsonlString(log)}\n`);
  if (witnessProofs) {
    writeFileSync(new URL('did-witness.json', directory), `${JSON.stringify(witnessProofs, null, 2)}\n`);
  }
  const { versionId, versionTime, created, updated, updateKeys, nextKeyHashes, prerotation, witness, deactivated } =
    meta;
  const expected = {
    did: log.at(-1)?.state.id,
    document: doc,
    meta: { versionId, versionTime, created, updated, updateKeys, nextKeyHashes, prerotation, witness, deactivated },
  };
  writeFileSync(new URL('expected.json', directory), `${JSON.stringify(expected, null, 2)}\n`);
}

async function mldsaVector(name: string, algorithm: 'ML-DSA-44' | 'ML-DSA-65'): Promise<void> {
  const key = await createMldsaKey(algorithm);
  const next = await createMldsaKey(algorithm);
  const created = await createDID({
    address: ADDRESS,
    method: 'did:webvh:1.1',
    signer: key.signer,
    updateKeys: [key.multikey],
    verificationMethods: [{ ...verificationMethod(key.multikey, 'key-1'), purpose: 'authentication' }],
    created: T0,
  });
  const rotated = await updateDID({
    log: created.log,
    signer: key.signer,
    updateKeys: [next.multikey],
    verificationMethods: [{ ...verificationMethod(next.multikey, 'key-2', created.did), purpose: 'authentication' }],
    updated: T1,
  });
  writeVector(name, rotated);
}

async function upgradeVector(): Promise<void> {
  const ed = await createEd25519Key();
  const ml = await createMldsaKey('ML-DSA-44');
  const created = await createDID({
    address: ADDRESS,
    signer: ed.signer,
    updateKeys: [ed.multikey],
    verificationMethods: [{ ...verificationMethod(ed.multikey, 'ed-1'), purpose: 'authentication' }],
    created: T0,
  });
  const upgraded = await updateDID({
    log: created.log,
    signer: ed.signer,
    method: 'did:webvh:1.1',
    updateKeys: [ed.multikey, ml.multikey],
    updated: T1,
  });
  const rotated = await updateDID({
    log: upgraded.log,
    signer: ml.signer,
    updateKeys: [ml.multikey],
    verificationMethods: [{ ...verificationMethod(ml.multikey, 'mldsa-1', created.did), purpose: 'authentication' }],
    updated: T2,
  });
  writeVector('v1.0-to-v1.1', rotated);
}

async function witnessVector(): Promise<void> {
  const key = await createMldsaKey('ML-DSA-44');
  const witness = await createMldsaKey('ML-DSA-65');
  const created = await createDID({
    address: ADDRESS,
    method: 'did:webvh:1.1',
    signer: key.signer,
    updateKeys: [key.multikey],
    verificationMethods: [{ ...verificationMethod(key.multikey, 'key-1'), purpose: 'authentication' }],
    witness: { threshold: 1, witnesses: [{ id: `did:key:${witness.multikey}` }] },
    created: T0,
  });
  const witnessProof = await signWitnessProofEntry({
    trustedLog: [],
    candidateLog: created.log,
    witnessSigner: witness.signer,
    witnessProofs: [],
  });
  writeVector('v1.1-mldsa-witness', { ...created, witnessProofs: [witnessProof] });
}

await mldsaVector('v1.1-mldsa44', 'ML-DSA-44');
await mldsaVector('v1.1-mldsa65', 'ML-DSA-65');
await upgradeVector();
await witnessVector();

async function vhMldsaVector(): Promise<void> {
  const key = await createMldsaKey('ML-DSA-44');
  const next = await createMldsaKey('ML-DSA-44');
  const created = await vh.createDID({
    signer: key.signer,
    updateKeys: [key.multikey],
    verificationMethods: [{ ...verificationMethod(key.multikey, 'key-1'), purpose: 'authentication' }],
    created: T0,
  });
  const rotated = await vh.updateDID({
    log: created.log,
    signer: key.signer,
    updateKeys: [next.multikey],
    verificationMethods: [{ ...verificationMethod(next.multikey, 'key-2', created.did), purpose: 'authentication' }],
    updated: T1,
  });
  writeVector('vh-mldsa44', rotated);
}

async function vhEd25519ToMldsaVector(): Promise<void> {
  const ed = await createEd25519Key();
  const ml = await createMldsaKey('ML-DSA-44');
  const created = await vh.createDID({
    signer: ed.signer,
    updateKeys: [ed.multikey],
    verificationMethods: [{ ...verificationMethod(ed.multikey, 'ed-1'), purpose: 'authentication' }],
    created: T0,
  });
  const rotated = await vh.updateDID({
    log: created.log,
    signer: ed.signer,
    updateKeys: [ml.multikey],
    updated: T1,
  });
  const signedByMldsa = await vh.updateDID({
    log: rotated.log,
    signer: ml.signer,
    verificationMethods: [{ ...verificationMethod(ml.multikey, 'mldsa-1', created.did), purpose: 'authentication' }],
    updated: T2,
  });
  writeVector('vh-ed25519-to-mldsa', signedByMldsa);
}

async function vhWitnessVector(): Promise<void> {
  const key = await createMldsaKey('ML-DSA-44');
  const witness = await createMldsaKey('ML-DSA-65');
  const created = await vh.createDID({
    signer: key.signer,
    updateKeys: [key.multikey],
    verificationMethods: [{ ...verificationMethod(key.multikey, 'key-1'), purpose: 'authentication' }],
    witness: { threshold: 1, witnesses: [{ id: `did:key:${witness.multikey}` }] },
    created: T0,
  });
  // signWitnessProofEntry validates under the did:webvh profile, so the proof is built directly.
  const versionId = created.log[0].versionId;
  const proof = await createWitnessProof(
    async (document, proof) => ({ proof: await witness.signer.sign({ document, proof: proof! }) }),
    versionId,
    witness.signer.getVerificationMethodId()
  );
  writeVector('vh-mldsa-witness', { ...created, witnessProofs: [{ versionId, proof: [proof] }] });
}

await vhMldsaVector();
await vhEd25519ToMldsaVector();
await vhWitnessVector();
