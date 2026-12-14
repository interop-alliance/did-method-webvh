export { hashChainIsValid, scidIsFromHash, verifyEntryProofs } from './assertions.js';
export {
  BASE_CONTEXT,
  DID_PLACEHOLDER,
  METHOD_PROTOCOL_V1_0,
  METHOD_PROTOCOL_V1_1,
  PLACEHOLDER as SCID_PLACEHOLDER,
} from './constants.js';
export {
  AbstractCrypto,
  createDataIntegrityProofTemplate,
  createDocumentSigner,
  createSigningInput,
  prepareDataForSigning,
  signDataIntegrityProof,
  signerFromDidKeySigner,
  signerFromExternalKey,
} from './cryptography.js';
export { dereferenceVerificationMethod, parseVerificationMethodUrl } from './dereference.js';
export { convertWebvhIdToWebId, createVMID, generateParallelDidWeb } from './did-document.js';
export * from './interfaces.js';
export { createDID, deactivateDID, dereference, resolveDID, resolveDIDFromLog, updateDID } from './method.js';
export { WitnessThresholdError } from './method_versions/method.v1.0.resolution.js';
export type {
  ParsedDidUrl,
  PathHandlerSelection,
  PathHandlerService,
  VersionSelectorParameter,
} from './path-handler.js';
export {
  isPathHandler,
  PATH_HANDLER_SERVICE_TYPE,
  parseDidUrl,
  pathHandlerUrl,
  selectPathHandler,
  VERSION_SELECTOR_PARAMETERS,
} from './path-handler.js';
export type { ResolutionOptionsError, WebvhDocumentMetadata } from './resolver-result.js';
export {
  mapErrorToCode,
  toErrorMeta,
  toErrorResult,
  toResolutionResult,
  validateResolutionSelectors,
  validateSingleVersionSelector,
  WEBVH_ERROR_TYPES,
} from './resolver-result.js';
export { canonicalizeStrict } from './utils/canonicalize.js';
export { deriveHash, deriveNextKeyHash } from './utils/crypto.js';
export { MultibaseEncoding, multibaseDecode, multibaseEncode } from './utils/multiformats.js';
export { replaceValueInObject } from './utils/object.js';
export type { DidWebvh } from './utils.js';
export {
  buildVersionId,
  fetchLogFromIdentifier,
  getBaseUrl,
  getFileUrl,
  logToJsonlString,
  normalizeCreateDidAddress,
  parseAndValidateVersionId,
  parseDidKeyDid,
  parseDidKeyVerificationMethod,
  parseDidWebvh,
  parseDidWebvhIdentifier,
  parseVersionId,
  readLogFromString,
} from './utils.js';
export { defaultWebvhLogVerifier } from './verifier.js';
export { createResolveVM, resolveVM } from './vm-resolver.js';
export { createWitnessProof, fetchWitnessProofs } from './witness.js';
export { signWitnessProofEntry } from './witness-signing.js';
