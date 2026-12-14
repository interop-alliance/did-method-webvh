import { generate, type MldsaAlgorithm } from '@interop/mldsa-multikey';
import { BASE_CONTEXT, METHOD_PROTOCOL_V1_0, METHOD_PROTOCOL_V1_1, PLACEHOLDER } from '../src/constants.js';
import { signerFromExternalKey } from '../src/cryptography.js';
import type { DataIntegrityCryptosuite, DIDLog, DIDLogEntry, Signer, VerificationMethod } from '../src/interfaces.js';
import { createDID } from '../src/method.js';
import { deriveHash } from '../src/utils/crypto.js';
import { type MultibaseEncoding, multibaseDecode, multibaseEncode } from '../src/utils/multiformats.js';
import { replaceValueInObject } from '../src/utils/object.js';
import { buildVersionId } from '../src/utils.js';
import { appendEntry, createTestSigner, generateTestVerificationMethod, signProofSet } from './utils.js';

export type { MldsaAlgorithm };
export { appendEntry, signProofSet };

export const V1_0 = METHOD_PROTOCOL_V1_0;
export const V1_1 = METHOD_PROTOCOL_V1_1;

/** A did:webvh DID created with the API, signed by `key`. */
export function createDIDWithKey(key: TestKey, overrides: Partial<Parameters<typeof createDID>[0]> = {}) {
  return createDID({
    address: 'example.com',
    signer: key.signer,
    updateKeys: [key.multikey],
    verificationMethods: [{ ...key.vm, purpose: 'authentication' }],
    created: '2026-01-01T00:00:00Z',
    ...overrides,
  });
}

/** A key that signs log entries or witness proofs, with its multikey and did:key forms. */
export interface TestKey {
  multikey: string;
  /** `did:key:<multikey>` */
  did: string;
  signer: Signer;
  /** The public verification method, for a DID document. */
  vm: VerificationMethod;
}

/**
 * An ML-DSA key from `@interop/mldsa-multikey`, signing through
 * `signerFromExternalKey`, so its proofs name `did:key:<multikey>#vm`.
 */
export async function createMldsaKey(algorithm: MldsaAlgorithm = 'ML-DSA-44'): Promise<TestKey & { raw: Uint8Array }> {
  const keyPair = await generate({ algorithm });
  const multikey = keyPair.publicKeyMultibase;
  const { sign } = keyPair.didKeySigner();
  const { publicKey } = await keyPair.export({ publicKey: true, raw: true });
  return {
    multikey,
    did: `did:key:${multikey}`,
    signer: signerFromExternalKey({ publicKeyMultibase: multikey, sign }),
    vm: { type: 'Multikey', publicKeyMultibase: multikey },
    raw: publicKey!,
  };
}

/** An Ed25519 key, signing through the test crypto implementation. */
export async function createEd25519Key(): Promise<TestKey> {
  const key = await generateTestVerificationMethod();
  const multikey = key.publicKeyMultibase!;
  return {
    multikey,
    did: `did:key:${multikey}`,
    signer: createTestSigner(key),
    vm: { type: 'Multikey', publicKeyMultibase: multikey },
  };
}

/** `signer`, naming `verificationMethodId` in its proofs. */
export function withVerificationMethodId(signer: Signer, verificationMethodId: string): Signer {
  return {
    sign: (input) => signer.sign(input),
    getVerificationMethodId: () => verificationMethodId,
  };
}

/** `signer`, with its `proofValue` re-encoded in the multibase `encoding`. */
export function withProofValueEncoding(signer: Signer, encoding: MultibaseEncoding): Signer {
  return {
    async sign(input) {
      const { proofValue } = await signer.sign(input);
      return { proofValue: multibaseEncode(multibaseDecode(proofValue).bytes, encoding) };
    },
    getVerificationMethodId: () => signer.getVerificationMethodId(),
  };
}

/**
 * A did:webvh genesis entry on example.com with `parameters` written
 * verbatim (plus `scid`), signed by `signers`. It bypasses the authoring
 * checks of `createDID`, so a test can build logs that only resolution
 * judges.
 */
export async function buildGenesis({
  parameters,
  signers,
  versionTime = '2026-01-01T00:00:00Z',
  cryptosuite,
  method = 'webvh',
}: {
  parameters: Record<string, unknown>;
  signers: Signer[];
  versionTime?: string;
  cryptosuite?: DataIntegrityCryptosuite;
  method?: 'webvh' | 'vh';
}): Promise<DIDLog> {
  const id = method === 'webvh' ? `did:webvh:${PLACEHOLDER}:example.com` : `did:vh:${PLACEHOLDER}`;
  const template = {
    versionId: PLACEHOLDER,
    versionTime,
    parameters: { ...parameters, scid: PLACEHOLDER },
    state: { '@context': [...BASE_CONTEXT], id },
  } as DIDLogEntry;
  const scid = await deriveHash(template);
  const entry = replaceValueInObject(template, PLACEHOLDER, scid);
  entry.versionId = buildVersionId(1, await deriveHash(entry));
  entry.proof = await signProofSet(entry, signers, { cryptosuite });
  return [entry];
}
