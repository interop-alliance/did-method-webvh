import {
  createSigningInput,
  hashCanonicalDocument,
  resolvePublicKeyMultibase,
  validateWebvhProofShape,
} from './cryptography.js';
import {
  DEFAULT_CRYPTOSUITES,
  decodeProofKey,
  decodeProofValue,
  getCryptosuite,
  type PermittedCryptosuites,
} from './cryptosuites.js';
import type {
  DataIntegrityCryptosuite,
  DataIntegrityProof,
  DIDLogEntry,
  ResolveVerificationMethod,
  Verifier,
} from './interfaces.js';
import { type MethodProfile, type MethodVersion, WEBVH_PROFILE, WEBVH_VERSION_1_0 } from './method_versions/profile.js';
import { hashUpdateKey } from './utils/crypto.js';
import { isDidKey } from './utils/did-key.js';
import { decodeBase58Btc, decodeMultihash, MultihashAlgorithm } from './utils/multiformats.js';
import { isJsonObject } from './utils/object.js';
import { parseDidKeyVerificationMethod } from './utils.js';

function isString(value: unknown): boolean {
  return typeof value === 'string';
}

const STRING = { expected: 'a string', isValid: isString };
const BOOLEAN = { expected: 'a boolean', isValid: (value: unknown): boolean => typeof value === 'boolean' };
/**
 * Largest `ttl` the specification allows. Its range is "0 to 2^31", the DNS
 * TTL range of RFC 2181 that it cites, whose largest value is 2^31 - 1.
 */
const MAX_TTL_SECONDS = 2 ** 31 - 1;
const STRING_ARRAY = {
  expected: 'an array of strings',
  isValid: (value: unknown): boolean => Array.isArray(value) && value.every(isString),
};

/**
 * The parameters the v1.0 log format defines, each with the JSON type its value must
 * have. Keyed by the `DIDLogEntry` parameter names, so a parameter added to
 * the interface without a rule here fails type-checking.
 */
const PARAMETER_RULES: Record<
  keyof DIDLogEntry['parameters'],
  { expected: string; isValid: (value: unknown) => boolean }
> = {
  scid: STRING,
  method: STRING,
  updateKeys: STRING_ARRAY,
  nextKeyHashes: STRING_ARRAY,
  portable: BOOLEAN,
  // The threshold and witness list are checked by validateWitnessParameter.
  witness: { expected: 'a JSON object', isValid: isJsonObject },
  watchers: STRING_ARRAY,
  ttl: {
    expected: `an integer from 0 to ${MAX_TTL_SECONDS}`,
    isValid: (value) => Number.isInteger(value) && (value as number) >= 0 && (value as number) <= MAX_TTL_SECONDS,
  },
  deactivated: BOOLEAN,
};

/**
 * Requires a log entry's `parameters` to be an object holding only parameters
 * the method defines, each with a value of the defined JSON type. A `null`
 * value is deprecated by the specification but accepted, and is treated as the
 * parameter's default.
 *
 * @param parameters {unknown} The entry's `parameters` value.
 * @param version {string} The entry's version number, for the error message.
 * @param [profile] {MethodProfile} The method the log is read under. It
 *   supplies the `method` value, whether `portable` is defined (only for a
 *   method whose DID names a location), and whether a `null` value is
 *   accepted. Defaults to did:webvh.
 */
export function assertDefinedParameters(
  parameters: unknown,
  version: string,
  profile: Pick<MethodProfile, 'method' | 'hasLocation' | 'allowNullParameters'> = WEBVH_PROFILE
): void {
  const { method, hasLocation, allowNullParameters: allowNull } = profile;
  if (!isJsonObject(parameters)) {
    throw new Error(`version '${version}' parameters must be a JSON object`);
  }
  for (const [key, value] of Object.entries(parameters)) {
    if (!Object.hasOwn(PARAMETER_RULES, key) || (key === 'portable' && !hasLocation)) {
      throw new Error(`version '${version}' has unsupported parameter '${key}'; it is not defined by ${method}`);
    }
    const rule = PARAMETER_RULES[key as keyof DIDLogEntry['parameters']];
    if (!(allowNull && value === null) && !rule.isValid(value)) {
      throw new Error(`version '${version}' parameter '${key}' must be ${rule.expected}`);
    }
  }
}

/**
 * Generic log-entry proof verification: the format-independent half of
 * `documentStateIsValid`, with the two method-specific decisions injected --
 * `authorize` (which signing keys may extend the log; throws to refuse) and
 * `resolveVM` (how a proof's `verificationMethod` id resolves to key
 * material). Non-DID log profiles supply their own authorization rule
 * (e.g. verification against an externally verified controller document);
 * the did:webvh method is one caller, via `documentStateIsValid`.
 *
 * Each proof must be a `DataIntegrityProof` with purpose `assertionMethod`
 * and a cryptosuite in `cryptosuites` (`eddsa-jcs-2022` alone when omitted).
 * The resolved key's type must be the one that suite signs with, and an
 * ML-DSA `proofValue` must be base64url encoded. Resolves only after every
 * proof in the array verified, in order, throwing on the first failure;
 * callers that defer policy checks until after the call depend on this.
 */
export const verifyEntryProofs = async (
  entry: { proof?: DataIntegrityProof | DataIntegrityProof[] },
  {
    verifier,
    authorize,
    resolveVM,
    cryptosuites = DEFAULT_CRYPTOSUITES,
  }: {
    verifier?: Verifier;
    authorize: (proof: DataIntegrityProof) => void | Promise<void>;
    resolveVM: ResolveVerificationMethod;
    /** The cryptosuites the proofs may use. Defaults to `eddsa-jcs-2022` alone. */
    cryptosuites?: readonly DataIntegrityCryptosuite[];
  }
) => {
  if (!verifier) {
    throw new Error('Verifier implementation is required');
  }

  let { proof: proofs, ...rest } = entry;
  if (!proofs || (Array.isArray(proofs) && proofs.length === 0)) {
    throw new Error('Missing proof in DID log entry');
  }
  if (!Array.isArray(proofs)) {
    proofs = [proofs];
  }

  let entryHash: Uint8Array | undefined;
  for (let i = 0; i < proofs.length; i++) {
    const proof = proofs[i];
    if (!isJsonObject(proof)) {
      throw new Error(`Proof ${i} of the DID log entry must be a JSON object`);
    }
    if (typeof proof.verificationMethod !== 'string') {
      throw new Error(`Proof ${i} of the DID log entry must have a string verificationMethod`);
    }

    await authorize(proof);

    validateWebvhProofShape(proof, cryptosuites, (field, value) => {
      if (field === 'type') return `Unknown proof type ${value}`;
      if (field === 'proofPurpose') {
        return `Invalid proof purpose '${value}' for DID log entry proof. Expected 'assertionMethod'.`;
      }
      if (getCryptosuite(value)) {
        return `Cryptosuite ${value} is not permitted for this entry; permitted: ${cryptosuites.join(', ')}`;
      }
      return `Unknown cryptosuite ${value}`;
    });

    const { suite, keyBytes } = decodeProofKey(await resolvePublicKeyMultibase(resolveVM, proof.verificationMethod));
    if (suite.name !== proof.cryptosuite) {
      throw new Error(
        `Proof ${i} cryptosuite ${proof.cryptosuite} does not match its ${suite.algorithm} key; expected ${suite.name}`
      );
    }

    const { proofValue, ...restProof } = proof;
    const signature = decodeProofValue(proofValue);
    // Only the eddsa-jcs-2022 signing input reuses the document hash.
    if (!suite.createVerifyCryptosuite) {
      entryHash ??= await hashCanonicalDocument(rest);
    }
    const input = await createSigningInput(rest, restProof, { documentHash: entryHash });

    const verified = await verifier.verify(signature, input, keyBytes, suite.algorithm);

    if (!verified) {
      throw new Error(`Proof ${i} failed verification (proofValue: ${proofValue})`);
    }
  }
  return true;
};

/**
 * Verifies a did:webvh (or did:vh) log entry's proofs against the keys
 * authorized to sign it. `methodVersion` is the method version in effect for
 * the entry: it sets the permitted cryptosuites, and whether one key may sign
 * more than one of the entry's proofs. It defaults to did:webvh 1.0.
 */
export const documentStateIsValid = async (
  entry: DIDLogEntry,
  {
    updateKeys,
    verifier,
    resolveVM,
    methodVersion = WEBVH_VERSION_1_0,
  }: {
    updateKeys: string[];
    verifier?: Verifier;
    /** Injected by the method layer; the default lives in `vm-resolver.ts`. */
    resolveVM: ResolveVerificationMethod;
    methodVersion?: MethodVersion;
  }
) => {
  const signingKeys = new Set<string>();
  return verifyEntryProofs(entry, {
    verifier,
    cryptosuites: methodVersion.cryptosuites,
    authorize: (proof) => {
      if (!isDidKey(proof.verificationMethod)) {
        throw new Error(`Unsupported verification method for DID log entry authorization: ${proof.verificationMethod}`);
      }

      const { keyMultibase } = parseDidKeyVerificationMethod(proof.verificationMethod);
      if (!updateKeys.includes(keyMultibase)) {
        throw new Error(`Key ${proof.verificationMethod} is not authorized to update.`);
      }
      if (methodVersion.uniqueProofKeys && signingKeys.has(keyMultibase)) {
        throw new Error(`Key ${proof.verificationMethod} signs more than one proof of the entry.`);
      }
      signingKeys.add(keyMultibase);
    },
    resolveVM,
  });
};

export const hashChainIsValid = (derivedHash: string, logEntryHash: string) => {
  return derivedHash === logEntryHash;
};

/**
 * Requires every key an entry reveals under pre-rotation to hash to a value
 * in the previous `nextKeyHashes`. Each key must also be of a type the
 * method version in effect permits (`methodVersion`, did:webvh 1.0 by
 * default): Ed25519 alone under did:webvh 1.0, and also ML-DSA-44,
 * ML-DSA-65 and ML-DSA-87 under did:webvh 1.1 and did:vh 1.0.
 */
export const newKeysAreInNextKeys = async (
  updateKeys: string[],
  previousNextKeyHashes: string[],
  methodVersion: PermittedCryptosuites = WEBVH_VERSION_1_0
): Promise<void> => {
  if (previousNextKeyHashes.length === 0) {
    return;
  }

  for (const key of updateKeys) {
    const keyHash = await hashUpdateKey(key, methodVersion);
    if (!previousNextKeyHashes.includes(keyHash)) {
      throw new Error(`Invalid update key ${keyHash}. Not found in nextKeyHashes ${previousNextKeyHashes}`);
    }
  }
};

/** The key algorithm of `value` when it is a multikey some suite signs with. */
const multikeyAlgorithm = (value: string): string | undefined => {
  try {
    return decodeProofKey(value).suite.algorithm;
  } catch {
    return undefined;
  }
};

/**
 * Validates a `nextKeyHashes` list: every entry must be a bare base58btc
 * SHA-256 multihash, as produced by `deriveNextKeyHash`. Rejects a `did:key`
 * or multikey passed in place of its hash, which would otherwise yield a log
 * that can no longer rotate keys. Returns a fresh copy of the list.
 */
export const assertValidNextKeyHashes = (nextKeyHashes: unknown, context = 'nextKeyHashes'): string[] => {
  if (!Array.isArray(nextKeyHashes)) {
    throw new Error(`${context} must be an array of derived pre-rotation key hashes`);
  }

  return nextKeyHashes.map((nextKeyHash, index) => {
    const label = `${context}[${index}]`;
    if (typeof nextKeyHash !== 'string' || nextKeyHash.length === 0) {
      throw new Error(`${label} must be a non-empty derived pre-rotation key hash`);
    }

    if (isDidKey(nextKeyHash)) {
      throw new Error(
        `${label} must be a derived pre-rotation key hash, not a did:key. Use deriveNextKeyHash() first.`
      );
    }

    try {
      decodeMultihash(decodeBase58Btc(nextKeyHash), MultihashAlgorithm.SHA2_256);
    } catch (hashError) {
      const algorithm = multikeyAlgorithm(nextKeyHash);
      if (algorithm) {
        throw new Error(
          `${label} must be a derived pre-rotation key hash, not an ${algorithm} multikey. Use deriveNextKeyHash() first.`
        );
      }
      const message = hashError instanceof Error ? hashError.message : String(hashError);
      throw new Error(`${label} must be a base58btc-encoded SHA-256 multihash: ${message}`);
    }
    return nextKeyHash;
  });
};

/**
 * Validate that SCID uses SHA-256 (0x12) multihash algorithm.
 * Per spec: "SHA-256 [[spec:rfc6234]] (multihash code `0x12`) **only**"
 */
const validateScidAlgorithmIsSha256 = (scid: string): void => {
  let algorithm: number;
  try {
    algorithm = decodeMultihash(decodeBase58Btc(scid)).algorithm;
  } catch (error) {
    throw new Error(`Invalid SCID format: ${error instanceof Error ? error.message : String(error)}`);
  }
  if (algorithm !== MultihashAlgorithm.SHA2_256) {
    throw new Error(`SCID multihash algorithm must be SHA-256 (0x12), but got 0x${algorithm.toString(16)}`);
  }
};

export const scidIsFromHash = async (scid: string, hash: string) => {
  validateScidAlgorithmIsSha256(scid);
  return scid === hash;
};
