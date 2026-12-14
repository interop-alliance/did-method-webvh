/**
 * `did:key` parsing and update-key normalization.
 *
 * Imports only `multiformats.ts` and the leaf `cryptosuites.ts`, so
 * `utils.ts` and `utils/crypto.ts` can share one parser without import
 * cycles.
 */
import { decodeProofKey, type PermittedCryptosuites, requirePermittedKey } from '../cryptosuites.js';
import type { ParsedDidKeyVerificationMethod } from '../interfaces.js';
import { multibaseDecode } from './multiformats.js';

const DID_KEY_PREFIX = 'did:key:';

/** Whether `value` is a `did:key` DID or DID URL, by its prefix alone. */
export function isDidKey(value: string): boolean {
  return value.startsWith(DID_KEY_PREFIX);
}

function validateDidKeyMultibase(keyMultibase: string): void {
  if (!keyMultibase) {
    throw new Error('Malformed did:key identifier');
  }
  // A proof key is valid multibase, and decoding it here fills the memo the
  // later decodes of the same key read. Any other key gets the plain check.
  try {
    decodeProofKey(keyMultibase);
    return;
  } catch {}

  try {
    multibaseDecode(keyMultibase);
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    throw new Error(`Malformed did:key identifier: ${message}`);
  }
}

export function parseDidKeyDid(input: string): { did: string; keyMultibase: string } {
  if (typeof input !== 'string') {
    throw new Error('did:key DID must be a string');
  }

  const match = input.match(/^did:key:([^#/?]+)$/);
  if (!match) {
    throw new Error('Malformed did:key DID');
  }

  const keyMultibase = match[1];
  validateDidKeyMultibase(keyMultibase);

  return {
    did: `${DID_KEY_PREFIX}${keyMultibase}`,
    keyMultibase,
  };
}

/**
 * The fixed fragment of the `did:key` verification method of a base64url
 * (`u`) multikey, such as an ML-DSA key (w3c-ccg/did-key-spec#78).
 */
export const DID_KEY_VM_FRAGMENT = 'vm';

/**
 * The `did:key` verification method id written for a key:
 * `did:key:<multikey>#vm` for a base64url (`u`) multikey such as an ML-DSA
 * key, and `did:key:<multikey>#<multikey>` for any other (Ed25519).
 *
 * @param publicKeyMultibase {string} The key's multikey.
 * @returns {string} The verification method id.
 */
export function didKeyVerificationMethodId(publicKeyMultibase: string): string {
  const fragment = publicKeyMultibase.startsWith('u') ? DID_KEY_VM_FRAGMENT : publicKeyMultibase;
  return `${DID_KEY_PREFIX}${publicKeyMultibase}#${fragment}`;
}

/**
 * Parses a `did:key` verification method id. The id must be
 * `did:key:<multikey>#<multikey>`, or `did:key:<multikey>#vm` when the
 * multikey is base64url (`u`) encoded. A fragmentless id, `#vm` on a
 * base58btc (`z`) multikey and any other fragment are refused. The key is
 * always the DID's multikey, so both accepted forms name the same key.
 */
export function parseDidKeyVerificationMethod(input: string): ParsedDidKeyVerificationMethod {
  if (typeof input !== 'string') {
    throw new Error('did:key verificationMethod must be a string');
  }

  if (input.startsWith('#')) {
    throw new Error('did:key verificationMethod must be an absolute DID URL');
  }

  const match = input.match(/^did:key:([^#/?]+)(?:#([^#/?]+))?$/);
  if (!match) {
    throw new Error('Malformed did:key verificationMethod');
  }

  const parsedDid = parseDidKeyDid(`${DID_KEY_PREFIX}${match[1]}`);
  const fragment = match[2];
  const body = parsedDid.keyMultibase;
  const vmFragment = fragment === DID_KEY_VM_FRAGMENT && body.startsWith('u');
  if (fragment !== body && !vmFragment) {
    throw new Error(
      `did:key verificationMethod must be did:key:<multikey>#<multikey>, or did:key:<multikey>#${DID_KEY_VM_FRAGMENT} ` +
        `for a base64url (multibase "u") multikey; got '${input}'`
    );
  }

  return {
    did: parsedDid.did,
    fragment,
    keyMultibase: body,
  };
}

/**
 * Normalizes one caller-supplied key to its bare multikey.
 *
 * Accepts a bare multikey, a `did:key:` DID, or a `did:key:` verification
 * method id. Throws when the input is malformed or is not a public key of a
 * type some proof cryptosuite signs with (Ed25519, ML-DSA-44, ML-DSA-65,
 * ML-DSA-87).
 * With `permitted`, the key's suite must also be among `permitted.cryptosuites`.
 *
 * @param key {string} Caller-supplied key.
 * @param [permitted] {object} The suites a key may sign with, and the method
 *   version named in the error.
 * @returns {string} The key as a bare multibase multikey.
 */
export function normalizeMultikey(key: string, permitted?: PermittedCryptosuites): string {
  if (typeof key !== 'string') {
    throw new Error('key must be a string');
  }
  // A `did:key:` DID carries no fragment; a verification method id does.
  let parsed: { keyMultibase: string };
  if (!key.startsWith(DID_KEY_PREFIX)) {
    parsed = parseDidKeyDid(`${DID_KEY_PREFIX}${key}`);
  } else if (key.includes('#')) {
    parsed = parseDidKeyVerificationMethod(key);
  } else {
    parsed = parseDidKeyDid(key);
  }
  const { keyMultibase } = parsed;
  if (permitted) {
    requirePermittedKey(keyMultibase, permitted);
  } else {
    decodeProofKey(keyMultibase);
  }
  return keyMultibase;
}
