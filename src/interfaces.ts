import type { IProblemDetails } from '@interop/data-integrity-core';
import type { MldsaAlgorithm } from '@interop/mldsa-multikey';

export type DataIntegrityProofPurpose =
  | 'authentication'
  | 'assertionMethod'
  | 'keyAgreement'
  | 'capabilityInvocation'
  | 'capabilityDelegation';

export type JsonPrimitive = string | number | boolean | null;
export type JsonValue = JsonPrimitive | JsonObject | JsonValue[];
export type JsonObject = { [key: string]: JsonValue };

export type DataIntegrityProofType = 'DataIntegrityProof';
/**
 * The cryptosuites of did:webvh log-entry and witness proofs. `eddsa-jcs-2022`
 * is the only one did:webvh 1.0 permits. did:webvh 1.1 and did:vh 1.0 add the
 * three ML-DSA suites.
 */
export type DataIntegrityCryptosuite = 'eddsa-jcs-2022' | 'mldsa44-jcs-2024' | 'mldsa65-jcs-2024' | 'mldsa87-jcs-2024';

/** The key algorithm of a proof's signing key, as passed to {@link Verifier.verify}. */
export type KeyAlgorithm = 'Ed25519' | MldsaAlgorithm;

export interface DataIntegrityProofTemplate {
  id?: string;
  type: DataIntegrityProofType;
  cryptosuite: DataIntegrityCryptosuite;
  verificationMethod: string;
  created: string;
  proofPurpose: DataIntegrityProofPurpose;
}

export type SignableDocument = DIDLogEntry | DIDDoc | Pick<DIDLogEntry, 'versionId'>;

export interface SigningInput<TDocument = SignableDocument> {
  document: TDocument;
  proof: DataIntegrityProofTemplate;
}

export interface SigningOutput {
  proofValue: string;
}

export interface Signer<TDocument = SignableDocument> {
  sign(input: SigningInput<TDocument>): Promise<SigningOutput>;
  getVerificationMethodId(): string;
}

export interface Verifier {
  /**
   * Verifies `signature` over `message` with the raw `publicKey` (multicodec
   * header stripped). `algorithm` names the key type and is always passed by
   * this library. A verifier that only handles Ed25519 can ignore it, but
   * then fails every ML-DSA proof.
   */
  verify(signature: Uint8Array, message: Uint8Array, publicKey: Uint8Array, algorithm?: KeyAlgorithm): Promise<boolean>;
}

/**
 * A fetch-compatible function used by the resolver for HTTP retrieval. The
 * resolver requires only `ok`, `status`, `text()` and `json()` on the
 * response, so an adapter over another HTTP client need not build a full
 * `Response`. Every request passes `redirect: 'error'` and an abort `signal`
 * in `init`. When `headers` (with a `get` method) and a WHATWG stream `body`
 * are present, they are used to stop reading an oversized body early;
 * otherwise the body is read with `text()` and measured afterwards. Both are
 * typed `unknown` and feature-tested, so plain-object headers and a Node
 * stream body are accepted. A response with `redirected: true`, or with a
 * non-empty `url` other than the one requested, is refused as a redirect.
 * The global `fetch` still satisfies this type.
 */
export type FetchLike = (
  input: string,
  init?: RequestInit
) => Promise<
  Pick<Response, 'ok' | 'status' | 'text' | 'json'> & {
    headers?: unknown;
    body?: unknown;
    redirected?: boolean;
    url?: string;
  }
>;

/**
 * Resolves a proof's `verificationMethod` id to its key material. The default
 * implementation handles `did:key` and `did:webvh`; injectable for other
 * schemes or for offline verification.
 */
export type ResolveVerificationMethod = (
  verificationMethod: string
) => Promise<{ publicKeyMultibase?: string } | null | undefined>;

export interface SignerOptions {
  verificationMethod?: VerificationMethod | null;
  useStaticId?: boolean;
}

/**
 * RFC 9457 problem details for a resolution failure; the shared shape from
 * `@interop/data-integrity-core` (`IProblemDetails`), re-exported under this
 * package's historical name.
 */
export type ProblemDetails = IProblemDetails;

/**
 * Codes surfaced on `didResolutionMetadata.error` -- the subset of the shared
 * `IDIDResolutionErrorCode` vocabulary this method emits.
 *
 * `invalidDid`/`notFound` match DID Core section 7.1.2; `invalidDidUrl` is
 * reserved for a DID URL that violates `did-url` syntax (e.g. malformed
 * percent-encoding); `invalidOptions` covers well-formed URLs carrying invalid
 * resolution options (conflicting or ill-typed version selectors) per the DID
 * Resolution spec's INVALID_OPTIONS; `internalError` covers
 * transport/resolver-side failures.
 */
export type DidResolutionError = 'invalidDid' | 'invalidDidUrl' | 'invalidOptions' | 'notFound' | 'internalError';

export interface DIDResolutionMeta {
  versionId: string;
  versionTime: string;
  created: string;
  updated: string;
  updateKeys: string[];
  scid: string;
  prerotation: boolean;
  /** Absent for a method whose DID names no location (did:vh). */
  portable?: boolean;
  /** Cache lifetime in seconds; the spec default (3600) when the log never sets `ttl`. */
  ttl: number;
  nextKeyHashes: string[];
  deactivated: boolean;
  witness?: WitnessParameter;
  watchers: string[];
  error?: DidResolutionError;
  problemDetails?: ProblemDetails;
}

export interface DIDDoc {
  '@context'?: string | string[] | object | object[];
  id?: string;
  controller?: string | string[];
  alsoKnownAs?: string[];
  authentication?: string[];
  assertionMethod?: string[];
  keyAgreement?: string[];
  capabilityInvocation?: string[];
  capabilityDelegation?: string[];
  verificationMethod?: VerificationMethod[];
  service?: ServiceEndpoint[];
}

export interface VerificationMethod {
  id?: string;
  type: string;
  controller?: string;
  publicKeyMultibase?: string;
  secretKeyMultibase?: string;
  // ML-DSA Multikey secret seed; rejected like secretKeyMultibase.
  secretSeedMultibase?: string;
  // A single verification relationship, or several -- the key is referenced by
  // id from each listed relationship. Absent (or empty) defaults to
  // authentication.
  purpose?: DataIntegrityProofPurpose | DataIntegrityProofPurpose[];
  publicKeyJwk?: JsonObject;
  use?: string;
}

export interface WitnessEntry {
  id: string; // did:key DID
}

export interface ParsedDidKeyVerificationMethod {
  did: string;
  fragment: string;
  keyMultibase: string;
}

/** Options for {@link signWitnessProofEntry}: the controller-proposed candidate log and the witness's signer. */
export interface WitnessSigningOptions {
  /** The log the witness has already accepted; empty when signing a genesis entry. */
  trustedLog: DIDLog;
  /** `trustedLog` plus exactly one new entry, the one to approve. */
  candidateLog: DIDLog;
  /** The witness's did:key signer. */
  witnessSigner: Signer<Pick<DIDLogEntry, 'versionId'>>;
  /** Witness proofs already published for the log; pass `[]` when there are none. Never fetched. */
  witnessProofs: WitnessProofFileEntry[];
  verifier?: Verifier;
}

export interface WitnessParameter {
  threshold?: number;
  witnesses?: WitnessEntry[];
}

export interface DataIntegrityProof {
  id?: string;
  type: DataIntegrityProofType;
  cryptosuite: DataIntegrityCryptosuite;
  verificationMethod: string;
  created: string;
  proofValue: string;
  proofPurpose: DataIntegrityProofPurpose;
}

export interface DIDLogEntry {
  versionId: string;
  versionTime: string;
  parameters: {
    method?: string;
    scid?: string;
    updateKeys?: string[];
    nextKeyHashes?: string[];
    portable?: boolean;
    witness?: WitnessParameter;
    watchers?: string[] | null;
    ttl?: number | null;
    deactivated?: boolean;
  };
  state: DIDDoc;
  proof?: DataIntegrityProof[];
}

export type DIDLog = DIDLogEntry[];

export interface ServiceEndpoint {
  id?: string;
  type: string | string[];
  serviceEndpoint?: string | string[] | JsonValue;
  [key: string]: unknown;
}

/** Result of a successful write operation (create/update): the DID, its document, meta, and the full log. */
export interface DIDOperationResult {
  did: string;
  doc: DIDDoc;
  meta: DIDResolutionMeta;
  log: DIDLog;
  webDoc?: DIDDoc;
}

export type CreateDIDResult = DIDOperationResult;

export type UpdateDIDResult = DIDOperationResult;

export interface CreateDIDInterface {
  /**
   * The `method` parameter value of the first entry. did:webvh accepts
   * `did:webvh:1.0` (the default) and `did:webvh:1.1`, which permits ML-DSA
   * keys and proofs. did:vh accepts only `did:vh:1.0`, which also permits
   * them.
   */
  method?: string;
  address?: string;
  signer: Signer;
  updateKeys: string[];
  verificationMethods?: VerificationMethod[];
  // How to derive verification-method id fragments from `publicKeyMultibase`:
  // 'short' (default) uses the last 8 chars; 'multibase' uses the full
  // multibase for a self-describing `#<publicKeyMultibase>` fragment.
  vmIdFragment?: 'short' | 'multibase';
  /**
   * The complete DID document to create, written with a `{SCID}` or `{DID}`
   * placeholder for the not-yet-derived identifier. Every verification method
   * must carry an explicit `id` and `controller`. Mutually exclusive with the
   * options that replace part of a document (`verificationMethods`,
   * `services`, the verification relationships, `alsoKnownAs`, `context`);
   * passing both throws. The append-style options `additionalContext` and
   * `alsoKnownAsWeb` are the exceptions -- they compose with an authored
   * document.
   */
  didDocument?: DIDDoc;
  services?: ServiceEndpoint[];
  paths?: string[];
  /**
   * Replaces the created document's `@context` wholesale; when unset the
   * document gets `BASE_CONTEXT`. Mutually exclusive with
   * `additionalContext` -- passing both throws.
   */
  context?: string | string[] | object | object[];
  /**
   * Context entries appended after `BASE_CONTEXT` (or, when `didDocument` is
   * supplied, after that document's own `@context`, falling back to
   * `BASE_CONTEXT` when it has none), deduplicated: a string entry already
   * present is skipped, and an object entry is skipped when its JSON
   * serialization matches an entry already present. Mutually exclusive with
   * `context` -- passing both throws.
   */
  additionalContext?: (string | object)[];
  alsoKnownAs?: string[];
  alsoKnownAsWeb?: boolean;
  portable?: boolean;
  nextKeyHashes?: string[];
  witness?: WitnessParameter | null;
  watchers?: string[] | null;
  created?: string;
  verifier?: Verifier;
  authentication?: string[];
  assertionMethod?: string[];
  keyAgreement?: string[];
  capabilityDelegation?: string[];
  capabilityInvocation?: string[];
  /**
   * Re-verify the freshly signed entry before returning (default true). Can be
   * disabled to halve the signing-path crypto cost when the signer is trusted.
   */
  selfVerify?: boolean;
}

export interface UpdateDIDInterface {
  log: DIDLog;
  signer: Signer;
  /**
   * Raises the log's `method` version, for example from `did:webvh:1.0` to
   * `did:webvh:1.1`. The new entry is written and verified under it. The
   * value in effect may be passed and changes nothing. A lower version
   * throws.
   */
  method?: string;
  /**
   * The complete proposed next DID document. When supplied it replaces the
   * prior state outright -- nothing is merged, so anything omitted here is
   * dropped from the updated document. Every verification method must carry
   * an explicit `id` and `controller`, and `id` must name either the DID being
   * updated or, on a portable move, the DID being moved from. Mutually
   * exclusive with the options that replace part of a document
   * (`verificationMethods`, `services`, the verification relationships,
   * `alsoKnownAs`, `context`); passing both throws. The append-style options
   * `additionalContext` and `alsoKnownAsWeb` are the exceptions -- they
   * compose with an authored document.
   */
  didDocument?: DIDDoc;
  services?: ServiceEndpoint[];
  /** New canonical address when moving a portable DID. */
  address?: string;
  paths?: string[];
  /** Append the parallel `did:web` alias and return its `webDoc`. */
  alsoKnownAsWeb?: boolean;
  /**
   * Optional explicit timestamp for the new DID log entry.
   *
   * When omitted, the implementation generates the timestamp internally.
   * This option is primarily intended for deterministic test/migration flows.
   */
  updated?: string;
  updateKeys?: string[];
  verificationMethods?: VerificationMethod[];
  // See CreateDIDInterface.vmIdFragment.
  vmIdFragment?: 'short' | 'multibase';
  /**
   * Replaces the updated document's `@context` wholesale. When unset, the
   * prior entry's `@context` is carried forward, falling back to
   * `BASE_CONTEXT` only when the prior document had none. Mutually exclusive
   * with `additionalContext` -- passing both throws.
   */
  context?: string | string[] | object | object[];
  /**
   * Context entries appended after the carried-forward `@context` (or, when
   * `didDocument` is supplied, after that document's own `@context`, falling
   * back to `BASE_CONTEXT` when it has none), deduplicated: a string entry
   * already present is skipped, and an object entry is skipped when its JSON
   * serialization matches an entry already present. Mutually exclusive with
   * `context` -- passing both throws.
   */
  additionalContext?: (string | object)[];
  alsoKnownAs?: string[];
  portable?: boolean;
  nextKeyHashes?: string[];
  witness?: WitnessParameter | null;
  watchers?: string[] | null;
  verifier?: Verifier;
  authentication?: string[];
  assertionMethod?: string[];
  keyAgreement?: string[];
  capabilityDelegation?: string[];
  capabilityInvocation?: string[];
  witnessProofs?: WitnessProofFileEntry[];
  /**
   * Fetch override used when the prior log is resolved and `did-witness.json`
   * must be retrieved. See {@link ResolutionOptions.fetch}.
   */
  fetch?: FetchLike;
  /** See {@link ResolutionOptions.network}. */
  network?: ResolutionOptions['network'];
  /** See {@link CreateDIDInterface.selfVerify}. */
  selfVerify?: boolean;
  /**
   * Trusted resolution meta for the supplied log's last entry. When provided,
   * the operation skips re-resolving (and re-verifying) the whole log and
   * folds the new entry onto this state instead -- opt-in for callers that
   * just resolved or created the log themselves.
   */
  priorMeta?: DIDResolutionMeta;
}

export interface DeactivateDIDInterface {
  log: DIDLog;
  signer: Signer;
  verifier?: Verifier;
  /**
   * `updateKeys` written to the deactivation entry. Defaults to `[]`, so the
   * deactivated DID lists no keys that could authorize a later entry.
   */
  updateKeys?: string[];
  witnessProofs?: WitnessProofFileEntry[];
  /** See {@link UpdateDIDInterface.fetch}. */
  fetch?: FetchLike;
  /** See {@link ResolutionOptions.network}. */
  network?: ResolutionOptions['network'];
  /** See {@link CreateDIDInterface.selfVerify}. */
  selfVerify?: boolean;
  /** See {@link UpdateDIDInterface.priorMeta}. */
  priorMeta?: DIDResolutionMeta;
}

export interface ResolutionOptions {
  versionNumber?: number;
  versionId?: string;
  versionTime?: Date;
  verificationMethod?: string;
  verifier?: Verifier;
  /** Verification-method resolver for proof verification; defaults to the built-in did:key / did:webvh resolver. */
  resolveVM?: ResolveVerificationMethod;
  scid?: string;
  /**
   * Out-of-band witness proofs. When absent they are fetched from the DID's
   * `did-witness.json`, unless `network` is `'none'`.
   */
  witnessProofs?: WitnessProofFileEntry[];
  /**
   * Supplies the log for a DID this resolver controls, so `resolveDID` skips the
   * HTTPS fetch. Return `undefined` to fall back to fetching over the network.
   */
  resolveControlledDid?: (did: string) => Promise<DIDLog | undefined>;
  /** Fetch override used to retrieve the DID log and `did-witness.json`; defaults to the global `fetch`. */
  fetch?: FetchLike;
  /**
   * Which network requests the call may make. `'default'` (also the behavior
   * when omitted) fetches what the call needs. With `'none'` the call makes
   * no network request, and `fetch` is not called. A log that requires
   * witness proofs then needs `witnessProofs`; without them, resolution
   * throws a `notFound` error rather than fetching them. A DID log is loaded
   * only through `resolveControlledDid`, and a log that callback does not
   * supply is reported as not found. `'log-only'` permits retrieval of DID
   * logs (the DID's own, and those of `did:webvh` verification methods) and
   * refuses the witness proof file, which then needs `witnessProofs` as it
   * does with `'none'`.
   */
  network?: 'default' | 'none' | 'log-only';
}

/**
 * The options that decide where a DID log comes from: a controlled-DID
 * callback first, then fetch unless `network` is `'none'`.
 */
export type LogSourceOptions = Pick<ResolutionOptions, 'fetch' | 'resolveControlledDid' | 'network'>;

export interface WitnessProofFileEntry {
  versionId: string;
  proof: DataIntegrityProof[];
}
