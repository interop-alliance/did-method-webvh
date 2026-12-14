/**
 * The Data Integrity cryptosuites of log-entry and witness proofs.
 *
 * One table names each suite, the multikey type of the key that signs with
 * it, the key algorithm passed to a `Verifier`, whether the suite is
 * post-quantum, and the multibase encoding of its `proofValue`. Which suites
 * a log may use is set by the method version in effect (see
 * `method_versions/profile.ts`), not here.
 *
 * The ML-DSA signing input comes from `@interop/mldsa-signature`. The
 * eddsa-jcs-2022 signing input stays in `cryptography.ts`.
 */
import type { IProofDescription } from '@interop/data-integrity-core';
import { createVerifyCryptosuite as createMldsa44VerifyCryptosuite } from '@interop/mldsa-signature/mldsa44-jcs-2024';
import { createVerifyCryptosuite as createMldsa65VerifyCryptosuite } from '@interop/mldsa-signature/mldsa65-jcs-2024';
import { createVerifyCryptosuite as createMldsa87VerifyCryptosuite } from '@interop/mldsa-signature/mldsa87-jcs-2024';
import type { DataIntegrityCryptosuite, KeyAlgorithm } from './interfaces.js';
import { decodeMultikey, MultibaseEncoding, MultikeyCodec, multibaseDecode } from './utils/multiformats.js';

export interface Cryptosuite {
  name: DataIntegrityCryptosuite;
  /** The multikey codec of the key that signs with this suite. */
  codec: MultikeyCodec;
  algorithm: KeyAlgorithm;
  postQuantum: boolean;
  /** The multibase encoding written for a `proofValue`; either is accepted on read. */
  proofValueEncoding: MultibaseEncoding;
  /** The `@interop/mldsa-signature` verify cryptosuite. Absent for eddsa-jcs-2022. */
  createVerifyCryptosuite?: typeof createMldsa44VerifyCryptosuite;
}

export const CRYPTOSUITES: readonly Cryptosuite[] = [
  {
    name: 'eddsa-jcs-2022',
    codec: MultikeyCodec.ED25519_PUB,
    algorithm: 'Ed25519',
    postQuantum: false,
    proofValueEncoding: MultibaseEncoding.BASE58_BTC,
  },
  {
    name: 'mldsa44-jcs-2024',
    codec: MultikeyCodec.MLDSA44_PUB,
    algorithm: 'ML-DSA-44',
    postQuantum: true,
    proofValueEncoding: MultibaseEncoding.BASE64URL_NO_PAD,
    createVerifyCryptosuite: createMldsa44VerifyCryptosuite,
  },
  {
    name: 'mldsa65-jcs-2024',
    codec: MultikeyCodec.MLDSA65_PUB,
    algorithm: 'ML-DSA-65',
    postQuantum: true,
    proofValueEncoding: MultibaseEncoding.BASE64URL_NO_PAD,
    createVerifyCryptosuite: createMldsa65VerifyCryptosuite,
  },
  {
    name: 'mldsa87-jcs-2024',
    codec: MultikeyCodec.MLDSA87_PUB,
    algorithm: 'ML-DSA-87',
    postQuantum: true,
    proofValueEncoding: MultibaseEncoding.BASE64URL_NO_PAD,
    createVerifyCryptosuite: createMldsa87VerifyCryptosuite,
  },
];

/** A method version's name and the cryptosuites it permits. */
export interface PermittedCryptosuites {
  /** The `method` parameter value, named in errors. */
  method: string;
  /** The cryptosuites its log-entry and witness proofs may use. */
  cryptosuites: readonly DataIntegrityCryptosuite[];
}

/** The suites permitted when a caller names none: eddsa-jcs-2022 only. */
export const DEFAULT_CRYPTOSUITES: readonly DataIntegrityCryptosuite[] = ['eddsa-jcs-2022'];

/** Every suite in the table. */
export const ALL_CRYPTOSUITES: readonly DataIntegrityCryptosuite[] = CRYPTOSUITES.map((suite) => suite.name);

/** The table entry for a cryptosuite name, or `undefined` for a name not in it. */
export function getCryptosuite(name: unknown): Cryptosuite | undefined {
  return CRYPTOSUITES.find((suite) => suite.name === name);
}

/** The table entry for a cryptosuite name. Throws for a name not in the table. */
export function requireCryptosuite(name: unknown): Cryptosuite {
  const suite = getCryptosuite(name);
  if (!suite) {
    throw new Error(`Unknown cryptosuite ${name}`);
  }
  return suite;
}

/** The suite that signs with a key of multikey codec `codec`. Throws when no suite does. */
export function cryptosuiteForCodec(codec: number): Cryptosuite {
  const suite = CRYPTOSUITES.find((candidate) => candidate.codec === codec);
  if (!suite) {
    throw new Error(`Unsupported key type for a proof: multicodec 0x${codec.toString(16)}`);
  }
  return suite;
}

/** The number of decoded proof keys kept. The oldest is dropped first. */
const DECODED_PROOF_KEY_LIMIT = 100;

/**
 * Decoded proof keys by multikey. A log names the same few keys in every
 * entry, and an ML-DSA multikey is a few kilobytes of base64url. Only keys
 * that decoded are kept.
 */
const decodedProofKeys = new Map<string, { suite: Cryptosuite; keyBytes: Uint8Array }>();

/**
 * Decodes a proof's signing key and finds the suite for its key type. Throws
 * for a malformed multikey and for a key type no suite signs with. Results
 * are memoized by multikey, and each call returns its own copy of the bytes.
 *
 * @param multikey {string} The signing key's multikey.
 * @returns {{ suite: Cryptosuite, keyBytes: Uint8Array }} The suite and the
 *   raw public key.
 */
export function decodeProofKey(multikey: string): { suite: Cryptosuite; keyBytes: Uint8Array } {
  let decoded = decodedProofKeys.get(multikey);
  if (!decoded) {
    const { codec, keyBytes } = decodeMultikey({ multikey });
    decoded = { suite: cryptosuiteForCodec(codec), keyBytes };
    if (decodedProofKeys.size >= DECODED_PROOF_KEY_LIMIT) {
      decodedProofKeys.delete(decodedProofKeys.keys().next().value as string);
    }
    decodedProofKeys.set(multikey, decoded);
  }
  return { suite: decoded.suite, keyBytes: decoded.keyBytes.slice() };
}

/**
 * Requires a key's type to be one whose suite is in `cryptosuites`.
 *
 * @param multikey {string} The key's multikey.
 * @param permitted {PermittedCryptosuites} The permitted suites, and the
 *   method version named in the error.
 * @returns {Cryptosuite} The suite for the key's type.
 */
export function requirePermittedKey(multikey: string, { method, cryptosuites }: PermittedCryptosuites): Cryptosuite {
  const { suite } = decodeProofKey(multikey);
  if (!cryptosuites.includes(suite.name)) {
    throw new Error(
      `${suite.algorithm} keys are not permitted by ${method}; it permits ${describeKeyTypes(cryptosuites)}`
    );
  }
  return suite;
}

/** The key types of `cryptosuites`, for error messages: `Ed25519, ML-DSA-44`. */
export function describeKeyTypes(cryptosuites: readonly DataIntegrityCryptosuite[]): string {
  return cryptosuites.map((name) => requireCryptosuite(name).algorithm).join(', ');
}

/** Whether `proof` uses a post-quantum cryptosuite. */
export function isPostQuantumProof(proof: { cryptosuite?: unknown }): boolean {
  return getCryptosuite(proof.cryptosuite)?.postQuantum ?? false;
}

/** Whether any proof of `entry` uses a post-quantum cryptosuite. */
export function entryHasPostQuantumProof(entry: { proof?: unknown }): boolean {
  return [entry.proof ?? []].flat().some((proof) => isPostQuantumProof(proof as { cryptosuite?: unknown }));
}

/**
 * Decodes a `proofValue` in either base58btc (`z`) or base64url (`u`)
 * multibase, whatever its suite. Any other prefix is refused.
 */
export function decodeProofValue(proofValue: string): Uint8Array {
  if (typeof proofValue !== 'string') {
    throw new Error('A proofValue must be a multibase string');
  }
  return multibaseDecode(proofValue).bytes;
}

/**
 * The ML-DSA signing input from `@interop/mldsa-signature`: the hash of the
 * JCS proof options followed by the hash of the JCS document. The suite's
 * `createVerifyData` modifies its arguments, so it is given copies.
 */
export async function createMldsaVerifyData(
  createVerifyCryptosuite: NonNullable<Cryptosuite['createVerifyCryptosuite']>,
  document: unknown,
  proof: object
): Promise<Uint8Array> {
  const cryptosuite = createVerifyCryptosuite();
  return cryptosuite.createVerifyData({
    cryptosuite,
    document: structuredClone(document) as Record<string, unknown>,
    proof: structuredClone(proof) as IProofDescription,
  });
}
