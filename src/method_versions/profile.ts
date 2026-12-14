/**
 * Method profiles for the shared v1.0 log code.
 *
 * did:webvh and did:vh share one log format: the same entry layout, SCID and
 * entry-hash algorithms, key authorization, pre-rotation and witness rules.
 * They differ in the DID syntax and in a small set of rules. The log code in
 * this directory reads those differences from a {@link MethodProfile} and
 * imports no method-specific constant or parser itself.
 */
import { DIDResolutionError } from '@interop/data-integrity-core';
import { METHOD_PROTOCOL_V1_0, METHOD_PROTOCOL_V1_1, VH_METHOD_PROTOCOL_V1_0 } from '../constants.js';
import {
  ALL_CRYPTOSUITES,
  DEFAULT_CRYPTOSUITES,
  entryHasPostQuantumProof,
  type PermittedCryptosuites,
} from '../cryptosuites.js';
import type { DIDLog } from '../interfaces.js';
import { parseDidWebvhIdentifier } from '../utils/did-identifier.js';
import { parseDidVhIdentifier } from '../utils/did-vh-identifier.js';

/** The parts of an entry's `state.id` the log code reads. */
export interface ParsedStateId {
  scid: string;
  /**
   * The location the DID names, compared between entries to detect a move.
   * Empty for a method whose DID carries no location.
   */
  locationKey: string;
  paths?: string[];
}

/** The rules of one `method` parameter value. */
export interface MethodVersion extends PermittedCryptosuites {
  /** Whether a key must not sign more than one of an entry's proofs. */
  uniqueProofKeys: boolean;
}

export interface MethodProfile {
  /** The `method` parameter value `createDID` writes by default. */
  method: string;
  /**
   * The `method` values a log of this method may declare, lowest version
   * first. A later entry may raise the version and must not lower it.
   */
  versions: readonly MethodVersion[];
  /**
   * Parses and validates an entry's `state.id`. `allowScidPlaceholder`
   * accepts the `{SCID}` creation-template form.
   */
  parseStateId(id: string, context: string, options?: { allowScidPlaceholder?: boolean }): ParsedStateId;
  /**
   * Whether the DID names a location. Portability (the `portable` parameter
   * and the location options of create and update), moves and the parallel
   * `did:web` alias exist only for a method that has one.
   */
  hasLocation: boolean;
  /** Whether a JSON `null` parameter value is accepted as the parameter's default. */
  allowNullParameters: boolean;
  /** Whether `versionTime` must be in whole seconds. */
  wholeSecondVersionTime: boolean;
  /** Whether an entry that sets `updateKeys` to `[]` ends the log. */
  emptyUpdateKeysEndLog: boolean;
  /** Whether every entry must declare `nextKeyHashes` while pre-rotation is active. */
  prerotationRequiresNextKeyHashes: boolean;
  /**
   * The error thrown for a `method` value this profile does not accept: one
   * not in `versions`, or a later entry's value lower than `current`, the
   * value in effect. `versionNumber` and `current` are set when a later
   * entry declares it, and absent for the first entry.
   */
  unsupportedMethodError(method: unknown, versionNumber?: number, current?: string): Error;
}

/** The did:webvh 1.0 rules, the default wherever a caller names no method version. */
export const WEBVH_VERSION_1_0: MethodVersion = {
  method: METHOD_PROTOCOL_V1_0,
  cryptosuites: DEFAULT_CRYPTOSUITES,
  uniqueProofKeys: false,
};

const WEBVH_VERSIONS: readonly MethodVersion[] = [
  WEBVH_VERSION_1_0,
  { method: METHOD_PROTOCOL_V1_1, cryptosuites: ALL_CRYPTOSUITES, uniqueProofKeys: true },
];

export const WEBVH_PROFILE: MethodProfile = {
  method: METHOD_PROTOCOL_V1_0,
  versions: WEBVH_VERSIONS,
  parseStateId: parseDidWebvhIdentifier,
  hasLocation: true,
  allowNullParameters: true,
  wholeSecondVersionTime: false,
  emptyUpdateKeysEndLog: false,
  prerotationRequiresNextKeyHashes: false,
  unsupportedMethodError: (method, versionNumber, current = METHOD_PROTOCOL_V1_0) => {
    if (versionNumber === undefined) {
      return new Error(`'${method}' is not a supported method version.`);
    }
    const currentIndex = WEBVH_VERSIONS.findIndex((version) => version.method === current);
    const expected = WEBVH_VERSIONS.slice(Math.max(currentIndex, 0)).map((version) => `'${version.method}'`);
    return new Error(
      `version '${versionNumber}' has unsupported or downgraded method '${method}'; expected ${expected.join(' or ')}`
    );
  },
};

/** A well-formed did:vh `method` value: `did:vh:<major>.<minor>`, no leading zeros. */
const VH_METHOD_VALUE_PATTERN = /^did:vh:(0|[1-9]\d*)\.(0|[1-9]\d*)$/;

export const VH_PROFILE: MethodProfile = {
  method: VH_METHOD_PROTOCOL_V1_0,
  // did:vh 1.0 starts from the latest did:webvh rules, those of did:webvh
  // 1.1: the ML-DSA cryptosuites beside eddsa-jcs-2022, and one proof per key.
  versions: [{ method: VH_METHOD_PROTOCOL_V1_0, cryptosuites: ALL_CRYPTOSUITES, uniqueProofKeys: true }],
  parseStateId: (id, context, options) => ({ scid: parseDidVhIdentifier(id, context, options), locationKey: '' }),
  hasLocation: false,
  allowNullParameters: false,
  wholeSecondVersionTime: true,
  emptyUpdateKeysEndLog: true,
  prerotationRequiresNextKeyHashes: true,
  // A well-formed value this library does not implement is an unsupported
  // feature. Anything else fails verification: another method's value, a
  // malformed one, or a later entry that lowers the version.
  unsupportedMethodError: (method, versionNumber) => {
    const message = `'${method}' is not a supported method version; expected '${VH_METHOD_PROTOCOL_V1_0}'`;
    const version = typeof method === 'string' ? VH_METHOD_VALUE_PATTERN.exec(method) : null;
    const lowersVersion = versionNumber !== undefined && version !== null && Number(version[1]) < 1;
    if (version === null || lowersVersion) {
      return new Error(message);
    }
    return new DIDResolutionError(message, { code: 'featureNotSupported' });
  },
};

/** The rules of `method` under `profile`, or `undefined` when it does not accept the value. */
export function findMethodVersion(profile: MethodProfile, method: unknown): MethodVersion | undefined {
  return profile.versions.find((version) => version.method === method);
}

/**
 * The rules `createDID` uses when no `method` option is given: those of
 * `profile.method`. A profile whose `method` is not among its versions (a
 * test fixture) gets the rules of its lowest version under that name.
 */
export function defaultMethodVersion(profile: MethodProfile): MethodVersion {
  return findMethodVersion(profile, profile.method) ?? { ...profile.versions[0], method: profile.method };
}

/** Whether `next` is lower than `current` in `profile`'s version order. */
export function lowersMethodVersion(profile: MethodProfile, current: MethodVersion, next: MethodVersion): boolean {
  return profile.versions.indexOf(next) < profile.versions.indexOf(current);
}

/**
 * The rules in effect after the last entry of `log`: those of the last
 * `method` value an entry declares. Throws when that value is not one
 * `profile` accepts.
 */
export function methodVersionOfLog(log: DIDLog, profile: MethodProfile): MethodVersion {
  const declared = log.findLast((entry) => typeof entry.parameters?.method === 'string')?.parameters.method;
  const version = findMethodVersion(profile, declared);
  if (!version) {
    throw profile.unsupportedMethodError(declared);
  }
  return version;
}

/** Whether any entry of `log` has a proof that uses a post-quantum cryptosuite. */
export function logHasPostQuantumProof(log: DIDLog): boolean {
  return log.some(entryHasPostQuantumProof);
}
