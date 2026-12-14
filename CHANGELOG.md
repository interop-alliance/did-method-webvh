# Changelog

## 5.24.0 - 2026-12-14

### Changed

- did:vh (`did:vh:1.0`) now has the proof rules of `did:webvh:1.1`.
  - Log entry and witness proofs may use the ML-DSA cryptosuites. Update
    keys, witnesses and pre-rotation commitments may be ML-DSA keys.
  - A key may sign only one proof of an entry. A did:vh entry with two
    proofs by one key no longer resolves.
  - Once an entry has a post-quantum proof, every later entry needs one.
  - Authoring no longer refuses ML-DSA under did:vh.
  - There is no `did:vh:1.1`. A log declaring a newer did:vh version still
    returns `featureNotSupported`.

## 5.23.0 - 2026-12-14

### Added

- ML-DSA-44, -65 and -87 Multikey verification methods in did:webvh and
  did:vh documents, covered by tests and README guidance.
- `did:webvh:1.1` method version, following the open spec PR
  decentralized-identity/didwebvh#324. It may change before the PR merges.
  - Log entry and witness proofs may use `mldsa44-jcs-2024`,
    `mldsa65-jcs-2024` and `mldsa87-jcs-2024` (ML-DSA-44 / ML-DSA-65 /
    ML-DSA-87 keys, base64url multikeys; `proofValue` written as base64url)
    besides `eddsa-jcs-2022`. A proof's cryptosuite must match its key type.
  - Once an entry has a post-quantum proof, every later entry must have one.
  - A key must not sign more than one proof of a 1.1 entry.
  - A later entry may raise `method` from 1.0 to 1.1 and is verified under
    1.1. Lowering is rejected.
  - `createDID` accepts `method: 'did:webvh:1.1'`. `updateDID` gains a
    `method` option to raise the version. `createDID` still writes
    `did:webvh:1.0` by default.
  - Authoring refuses ML-DSA signers, update keys and witnesses under 1.0
    and under did:vh, and a non-post-quantum signer after a
    post-quantum proof.
  - Without pre-rotation, `createDID` and `updateDID` refuse an entry that
    leaves no ML-DSA key in `updateKeys` once the next entry needs a
    post-quantum proof. Emptying `updateKeys` and deactivation are exempt.
  - Resolution rejects an entry whose `updateKeys` lists a key of a type
    the method version does not permit, with or without pre-rotation. A 1.0
    or did:vh entry cannot list an ML-DSA key.
- `createSigningInput(document, proof)`, the signing input by cryptosuite.
  The ML-DSA input comes from `@interop/mldsa-signature`.
- `METHOD_PROTOCOL_V1_0` and `METHOD_PROTOCOL_V1_1` exported from the
  package root.
- `KeyAlgorithm` type. `Verifier.verify` (and `AbstractCrypto.verify`) take
  an optional fourth `algorithm` argument, which the resolver always passes.
  `defaultWebvhLogVerifier` verifies ML-DSA through `@interop/mldsa-multikey`.
- `verifyEntryProofs` takes an optional `cryptosuites` list (default
  `eddsa-jcs-2022` only).
- Test vectors in `test/vectors/`: 1.1 logs signed with ML-DSA-44 and with
  ML-DSA-65, a 1.0 log raised to 1.1, and a 1.1 log with an ML-DSA witness.
  `test/vectors/generate.ts` regenerates them.

### Fixed

- A log entry `proof` that is a string, or a proof that is not an object
  or lacks a string `verificationMethod`, is rejected with a descriptive
  error instead of a `TypeError`.
- The private-key guard on DID documents also rejects `secretSeedMultibase`
  (the ML-DSA Multikey secret), previously only `secretKeyMultibase`.
  `VerificationMethod` gains an optional `secretSeedMultibase` field.
- The private-key guard covers every document option `createDID` and
  `updateDID` are given. Before, `services` passed beside
  `verificationMethods` was not checked. `@context` values are not scanned,
  and `updateDID` does not scan state carried forward from the prior entry.

### Changed

- Breaking: `engines.node` is `>=24` (was `>=22`), as
  `@interop/mldsa-multikey` requires.
- Breaking: the `@interop/data-integrity-core` peer range is `^8.15.0` (was
  `^8.10.0`), for its ML-DSA multikey decoding.
- New runtime dependencies `@interop/mldsa-signature` and
  `@interop/mldsa-multikey` (previously a devDependency).
- `DataIntegrityCryptosuite` includes the three ML-DSA suites.
- `createDataIntegrityProofTemplate` takes the cryptosuite from the key type
  of a `did:key` verification method, and throws for a `did:key` of a key
  type no suite signs with (X25519, P-256 and so on). Other ids
  and undecodable keys keep `eddsa-jcs-2022`. `signerFromExternalKey` and
  `signerFromDidKeySigner` sign the input of that suite and encode an
  ML-DSA signature as base64url. `signerFromDidKeySigner` accepts base64url
  did:key ids.
- ML-DSA proofs name `did:key:<multikey>#vm` (w3c-ccg/did-key-spec#78).
  `AbstractCrypto.getVerificationMethodId` and `signerFromExternalKey`
  write it for ML-DSA keys. `signerFromDidKeySigner` accepts the `#vm` id of
  an `@interop/mldsa-multikey` `didKeySigner()`. Ed25519 keeps
  `did:key:<multikey>#<multikey>`.
- Breaking: a log entry or witness proof's `did:key` verification method
  must be `did:key:<multikey>#<multikey>`, or `did:key:<multikey>#vm` for a
  base64url multikey. A fragmentless `did:key`, `#vm` on a base58btc key
  and any other fragment are rejected, under every method version and for
  did:vh. The two accepted forms of one key are one key for the
  one-key-one-proof rule and for witness counting.
- A `proofValue` is read in base58btc (`z`) or base64url (`u`) for every
  cryptosuite and method version, in log entry and witness proofs. Writers
  keep `z` for `eddsa-jcs-2022` and `u` for the ML-DSA suites.
- `deriveNextKeyHash` accepts ML-DSA-44, ML-DSA-65 and ML-DSA-87 keys. A key
  type no cryptosuite signs with now fails with "Unsupported key type for a proof".
- Behavior change: resolution rejects a log entry that moves the DID unless
  its document lists the previous entry's `state.id` in `alsoKnownAs`
  (spec PR decentralized-identity/didwebvh#307). `updateDID` has added
  that alias on a move since 3.5.2. A move entry written by an earlier
  version lacks it and no longer resolves.

## 5.22.1 - 2026-12-02

### Changed

- Behavior change: `defaultWebvhLogVerifier` now uses strict verification
  (`zip215: false`), as upstream does. It rejects non-canonical point
  encodings (per RFC 8032) and small-order public keys, both of which it
  previously accepted. A log or witness proof that relied on either now
  fails verification. This applies wherever the default verifier is used.
- `package.json` declares `"sideEffects": false`, so bundlers can drop
  unused modules (upstream `64346f2`).

## 5.22.0 - 2026-11-23

### Added

- `parseVersionId(versionId)`. It splits a `versionId` into `{ version,
  versionNumber, entryHash }` and checks its shape, with no expected version
  number. The hash component is only checked for being non-empty.
  `parseAndValidateVersionId` now calls it.

### Fixed

- A `versionId` whose version prefix is zero, zero-padded (`01-...`) or above
  `Number.MAX_SAFE_INTEGER` is now rejected. Resolution previously accepted a
  zero-padded prefix at the matching log position.

## 5.21.0 - 2026-11-23

### Added

- `parseDidWebvh(did)` and the `DidWebvh` type. It validates a did:webvh
  identifier and returns a frozen `{ did, scid, domainComponent, host, port?,
  pathSegments }`, with the host and path segments percent-decoded (upstream
  PR #224). Upstream's `didWebvhToHttps` and `parseDidWebvhUrl` were not
  adopted. `getBaseUrl` and `parseDidUrl` cover them.
- `fetchLogFromIdentifier` is exported from the package index (upstream PR
  #226).

### Changed

- `readLogFromString` rejects a line that is not a JSON object, and names the
  line in the error.
- A did:webvh identifier with a percent-encoded U-label host whose last label
  is numeric is rejected when parsed. It was previously rejected only by
  `getBaseUrl` / `getFileUrl`.

## 5.20.0 - 2026-11-14

### Added

- `createDidVhDriver({ loadLog, verifier, fetch, network })`, a
  did-io-compatible did:vh driver, exported from the new `/vh/driver`
  subpath. `loadLog({ did })` returns `{ didLog, didWitness }` and is asked first.
  When it has no log, the log comes from the `src` DID URL parameter.
  `get()` dereferences verification-method and service fragments. With no
  version parameter it throws `invalidDid` when entries at the end of the
  log fail verification. `resolveDID()` returns the result envelope and does
  not throw.

## 5.19.0 - 2026-11-13

### Added

- `dereference(didUrl, options)`: DID URL path dereferencing per the
  specification's `PathHandler` mechanism. Resolves the DID, selects the
  `PathHandler` service with the longest matching `path`, and returns its
  `serviceEndpoint` with the rest of the path appended. Every `PathHandler`
  service is handled this way; the specification's separate `PathService`
  type is not required. Only the
  document's own services are considered; the implicit `#files` and `#whois`
  services are not applied. A trailing `/` on a service `path` is ignored, a
  `path` not starting with `/` never matches, a trailing `/` on the endpoint
  is dropped before the rest of the path is appended, and a deactivated DID
  or a resolution result carrying an error (such as an unmet witness
  threshold) throws. A `serviceEndpoint` that is not an absolute URI or
  carries a query or fragment is rejected. A
  version selector in the URL replaces the `verificationMethod` option as
  well as the version options. `parseDidUrl` takes an optional list of the
  DID parameters a caller supports, reports a malformed percent-encoding
  with the DID URL, requires `versionTime` to be UTC (as the resolver does),
  and rejects a `versionNumber` beyond the safe integer range.
  `parseDidUrl`, `selectPathHandler`, `pathHandlerUrl`, `isPathHandler`,
  `PATH_HANDLER_SERVICE_TYPE`, and `VERSION_SELECTOR_PARAMETERS` are
  exported for the individual steps.
  (Upstream issue #216.)
- `network` option (`'default'` or `'none'`) on `ResolutionOptions` (so
  `resolveDID`, `resolveDIDFromLog`, and `dereference`), `updateDID`,
  `deactivateDID`, and `createResolveVM`. With `'none'` the call makes no
  network request and `fetch` is not called. A log that requires witness
  proofs then needs `witnessProofs`. Without them, resolution throws a
  `notFound` `DIDResolutionError` ("Witness proofs not found ... supply
  witnessProofs"); an explicit `[]` is checked as an empty list. A DID log
  comes only from `resolveControlledDid`, and one it does not supply is
  reported as `notFound`. `createDidWebvhDriver` does not take the option.
- did:vh support (DIF did:vh Editors Draft v0.1), exported from the new
  `/vh` subpath: `createDID`, `updateDID`, `deactivateDID`, `resolveDID`,
  `resolveDIDFromLog`, `dereference`, `parseDidVhIdentifier`, and
  `deriveSrcReferences`. A did:vh DID is `did:vh:<scid>` and its entries
  declare `method: did:vh:1.0`. `resolveDID` takes the log directly
  (`didLog`, `didWitness`) or by reference (`srcLog`, `srcWitness`), with
  `versionId` / `versionTime` / `versionNumber` and `includeDidLog`.
  Loopback `http` and `file:` references need `local: true`. `dereference`
  reads the `src` DID URL parameter. `checkWatchers`, `extraWatchers` and
  `minCopies` return `featureNotSupported`. did:vh metadata has no
  `portable` member, so `DIDResolutionMeta.portable` is now optional. The
  API is unstable while the
  specification is an Editors Draft. The did:webvh exports are unchanged.
- `WitnessThresholdError` carries `versionNumber`, the version whose
  threshold was not met.
- `network: 'log-only'`: DID logs are fetched and the witness proof file is
  not, so a log that requires witness proofs needs `witnessProofs`.
- `FetchLike` responses may optionally carry `headers`, `body`, `redirected`,
  and `url`. Each member is feature-tested, so plain-object headers or a Node
  stream body fall back to `text()`.

### Changed

- The log code in `src/method_versions/` reads the method's rules from a
  method profile (`profile.ts`). did:webvh behavior is unchanged.
- `fetchWitnessProofs(did, fetch?, { timeoutMs?, maxBytes? })` and the DID
  log fetch are bounded. Each has a 10 second deadline covering the request
  and body read, a 5 MiB body limit, and refuses redirects.
  The bounds apply to a custom `fetch` too, which now receives
  `redirect: 'error'` and an abort `signal` in `init`. A response reporting
  `redirected: true`, or a `url` other than the one requested, is refused,
  and the body reader is cancelled at the deadline. Tests that assert the
  exact arguments of a custom `fetch` see a second `init` argument for both
  requests.
- BREAKING: `mapErrorToCode` no longer inspects error messages. A
  `DIDResolutionError` from `@interop/data-integrity-core` keeps its `code`;
  any other error is `invalidDid`. The log and witness fetches throw
  `DIDResolutionError`: `notFound` for a 404 or empty log, or a log not
  supplied offline; `internalError` for another HTTP status, a timeout, an
  oversized body, a redirect, or an error thrown by `fetch` (kept as
  `cause`). An error thrown by `resolveControlledDid` is `internalError`.
  Text taken from a log can no longer make it map to `notFound` or
  `internalError`.
- `did-witness.json` is located by replacing only the trailing file name of
  the log URL. A host or path segment containing `did.jsonl` is left intact.
- BREAKING: `deactivateDID` writes `updateKeys: []` to the deactivation
  entry unless `updateKeys` is supplied, and throws while pre-rotation is
  active (call `updateDID` with `nextKeyHashes: []` first). It no longer
  signs with pre-committed keys. (Upstream 86770dd.)
- BREAKING: resolution rejects a log entry whose `parameters` is not a JSON
  object or holds a key outside `scid`, `method`, `updateKeys`,
  `nextKeyHashes`, `portable`, `witness`, `watchers`, `ttl`, `deactivated`.
  This replaces the legacy `witnesses`/`witnessThreshold` rejection.
  (Upstream #221, 76aaf28; only the parameter check was ported.)
- BREAKING: resolution rejects a parameter whose value has the wrong JSON
  type, for example a string `watchers`, a non-boolean `portable` or
  `deactivated`, or a `ttl` that is not an integer from 0 to 2^31 - 1. A
  `null` value is still accepted.
- BREAKING: a witness `threshold` must be a JSON integer. A string or
  fraction, in a log or in `createDID`/`updateDID` input, throws
  `Witness threshold must be an integer`, including when the witness list is
  empty or absent. A string is no longer coerced. (Upstream e6eafc4.)
- BREAKING: only `{}` (or `null`) disables witnessing. Any other witness
  parameter needs a non-empty `witnesses` array and a `threshold`, and
  resolution rejects it otherwise. `{"threshold": 0, "witnesses": []}`,
  `{"threshold": 3}`, and `{"foo": 1}` were treated as no witnesses and now
  fail. `createDID` and `updateDID` write `{}`
  for witness input with no witnesses; `createDID` previously wrote it
  verbatim.
- BREAKING: in the `resolveDID` / `toResolutionResult` result,
  `didDocumentMetadata.ttl` and `didDocumentMetadata.witness.threshold` are
  strings. Log entries, `DIDResolutionMeta`, and `DEFAULT_TTL_SECONDS` keep
  numbers. (Upstream e6eafc4 for `threshold`.)
- Removed the `examples/routes/` fixture log. It used the legacy
  `witnesses`/`witnessThreshold` parameters and did not resolve.
- `parseVerificationMethodUrl` is built on `parseDidUrl`: a DID URL path
  throws, and an empty fragment is treated as none.

## 5.18.2 - 2026-11-05

### Fixed

- Update package lock.

## 5.18.1 - 2026-11-05

### Changed

- `createResolveVM()` recognizes a `VerificationMethodError` with the
  `isVerificationMethodError()` guard from `@interop/data-integrity-core`
  8.10.0 instead of a local `name` check.
- `@interop/data-integrity-core` is a peer dependency rather than a regular
  dependency, so a consumer and its DID resolver share one copy of the error
  classes and interfaces.

## 5.18.0 - 2026-10-29

### Added

- `normalizeCreateDidAddress` is exported from the package root: the
  create-time address normalization `createDID` runs, for a caller that
  builds a `{SCID}` controller template from a URL and path segments and
  needs the same canonical identifier.

## 5.17.0 - 2026-10-22

### Changed

- Resolution metadata `watchers` is always an array; a log that omits
  `watchers` or sets it to `null` resolves to `[]` (upstream `f1f1d7c`).
- DID addresses canonicalize the host to its lowercase A-label (`xn--`) form
  in every input form (bare domain, URL, `did:webvh` DID or `{SCID}`
  template). The host is decoded once and NFC-normalized; ASCII hosts are
  lowercased. A `{SCID}` placeholder (or the SCID, on update) in a host label
  or path segment is kept verbatim (upstream `9ad53c1`).
- Path segments of a `did:webvh` address and inherited prior-entry paths are
  canonicalized to uppercase-hex idchars, like other path input (upstream
  `9ad53c1`).
- Percent-encoded U-label identifiers still resolve; the derived URL uses the
  A-label host (upstream `9ad53c1`).
- Re-supplying a DID's current location on update, in any form, is not a move
  and keeps the existing DID (upstream `9ad53c1`).
- The SCID segment of a `did:webvh` identifier must be 46 base58btc
  characters (the `{SCID}` placeholder remains valid on create); malformed
  identifiers are rejected before any fetch (upstream `4036363`).

### Fixed

- Path segments from URL addresses and the `paths` option are percent-encoded
  as single DID path components (`:` to `%3A`, `~` to `%7E`) (upstream
  `40f26da`).
- Derived HTTPS URLs decode each DID path segment once and re-encode it with
  uppercase hex, per the DID-to-HTTPS transformation (upstream `d06764b`).
- Empty path segments in a `did:webvh` identifier or the `paths` option are
  rejected (upstream `d06764b`).
- Raw (unencoded) non-ASCII text in a `did:webvh` identifier is rejected
  (upstream `9ad53c1`).
- An encoded port must be one to five digits in the TCP range; `parseInt`
  no longer accepts trailing text such as `%3A8080x`.
- Path segments of a `did:webvh` identifier must consist of DID Core
  `idchar`s (ALPHA, DIGIT, `.`, `-`, `_`, or percent-encoded bytes); raw
  `@`, space, `~`, and similar characters are rejected.
- Percent-encoded ASCII characters in the host of a `did:webvh` identifier
  (such as `exa%41mple.com`) are rejected, so one location cannot be written
  as two identifiers; percent-encoding remains valid for U-label bytes.
- `generateParallelDidWeb` canonicalizes a lowercase `%3a` port separator in
  the source document's self-references, so the derived `did:web` document
  does not list itself under the other form.
- Hosts are validated as DNS names (label syntax, at least two labels, 253
  characters at most); `localhost` is still allowed (upstream `9ad53c1`).
- Runtimes whose `URL` cannot apply IDNA throw for non-ASCII hosts instead of
  deriving a wrong URL (upstream `9ad53c1`).
- Unpaired UTF-16 surrogates in address or path input are rejected (upstream
  `9ad53c1`).
- The parallel `did:web` document keeps `did:webvh` aliases from the source
  document's `alsoKnownAs` instead of rewriting them to `did:web` (upstream
  `51d86dc`).
- An update that omits `witness` no longer writes `witness: {}` (which
  disables witnessing); the previous configuration is retained, and
  `witness: null` still disables it (upstream `387787c`).
- Hosts that WHATWG URL reads as IPv4 literals (`127.1`, `0x7f.1`, `01.1`, a
  numeric last label) are rejected in every input form, not only the dotted
  quad.
- On update, a `did:webvh` address must carry the SCID of the DID being
  updated; another SCID is rejected instead of being rewritten.
- The ASCII labels and total length of a percent-encoded U-label identifier
  are validated when the identifier is parsed, instead of failing later when
  its URL is derived.
- Decoded control characters in a path segment are rejected, including tab,
  CR, and LF in a URL address, which WHATWG URL strips before parsing.
- A host label that is itself SCID-shaped (46 base58btc characters) no longer
  makes a `{SCID}` template unparseable.
- An update with an `address` no longer fails when the previous DID resolves
  but cannot be re-canonicalized as an address; it is treated as a different
  location.
- `DIDResolutionMeta.watchers` is typed as a required array.

## 5.16.0 - 2026-10-20

### Security

- Resolution rejects a log entry whose `proof` is an empty array; previously
  it passed the missing-proof guard and verified as authorized (upstream
  `c9eaff4`).
- The genesis entry's published `versionId` hash is now compared with the
  derived entry hash, as later entries already were; a tampered genesis
  `versionId` with a valid SCID and proof no longer resolves (upstream
  `d8784a6`).
- Resolution throws `Log entry '<versionId>' follows a deactivation entry`
  for any entry after a deactivation, so a validly signed appended entry can
  no longer undo a deactivation (upstream `c07e2a9`).
- Witness thresholds are enforced for historical selectors even when a later
  log entry is invalid. After a failed traversal, enforcement runs over the
  validated prefix for the selected version and its predecessors only. Proofs
  over never-validated entries do not count (upstream `46f0a36`, `72ba349`).
- `resolveDID` with a historical selector now reports `invalidDid` when the
  requested DID matches no valid log version's `state.id`; previously the
  historical fallback swallowed the mismatch and returned the snapshot.
- `fetchWitnessProofs` throws when the `did-witness.json` body is not a JSON
  array instead of failing later with a `TypeError`.

### Added

- `signWitnessProofEntry({ trustedLog, candidateLog, witnessSigner,
  witnessProofs, verifier? })` validates a controller-proposed candidate log
  and signs its final entry as a witness: the candidate must extend the
  trusted tip by one entry (or be a lone genesis entry), the whole log is
  resolved, earlier witness thresholds are enforced against the supplied
  proofs, and the signer must be in the governing witness list. Nothing is
  fetched (upstream `9956d8c`, `ff5e55b`, `62e0dc4`, `c43ba83`).
- `fetchWitnessProofs` is exported from the package root (upstream
  `62e0dc4`).

### Changed

- `fetchWitnessProofs` returns an empty list only on a 404. Any other HTTP
  status or a failed fetch now throws, so a transport failure surfaces as
  `internalError` instead of `Witness threshold not met` (upstream
  `e4e2788`).
- A `versionTime` selector equal to an entry's own `versionTime` selects that
  entry (upstream `e0abed3`).
- Runtime `console.error` / `console.warn` calls in log fetching and witness
  proof verification were removed (upstream `e4e2788`).

### Removed

- The blind `signWitnessProofEntry(options)` and `signWitnessProofEntries(...)`
  helpers and the `WitnessSigningResult` type. `WitnessSigningOptions` now
  describes the new validating function. Use `createWitnessProof` to sign a
  proof without validation (upstream `9956d8c`).

## 5.15.0 - 2026-10-12

### Changed

- The did-io driver's `get()` throws `VerificationMethodError` (from
  `@interop/data-integrity-core`) with code `notFound` and the requested DID
  URL in `verificationMethod` when a `did#fragment` names a node the resolved
  document does not have. An absent node has no kind, so a missing service
  fragment is reported the same way. The message is unchanged.
- `createResolveVM` / `resolveVM` throw the same `VerificationMethodError`
  (code `notFound`) when a `did:webvh` verification-method URL names no
  member, instead of wrapping it as `Error resolving VM ...`. Other failures
  are still wrapped, now with the original error as `cause`. Entry-proof and
  witness-proof verification throw it when the resolver returns no key. The
  messages are unchanged.
- Update to `@interop/data-integrity-core@8.9.0`.

## 5.14.0 - 2026-10-11

### Added

- `replaceValueInObject(obj, searchValue, replaceValue)` is exported from the
  package root. It is the structural string substitution the resolver uses to
  recompute a SCID (every occurrence of `searchValue` in every string reachable
  from `obj`, returned as a fresh structure), so a consumer verifying a
  did:webvh-shaped log can run the same substitution instead of re-deriving
  it.

## 5.13.0 - 2026-10-08

### Added

- `dereferenceVerificationMethod(log, didUrl)` answers a verification-method
  DID URL of the form `did:webvh:<scid>:<host>?versionId=<id>#<fragment>`
  over an already-loaded log. It returns the member `<document id>#<fragment>`
  of the document at that version, or of the latest document when the
  `versionId` parameter is absent, and `null` when the version or the member
  does not exist. The member is matched by the document's own id, so a
  portable DID's pre-move versions are reachable under the current DID. It
  makes no network request and does not verify the log; the caller passes a
  log it has already verified.
- `parseVerificationMethodUrl(didUrl)` splits such a URL into its bare DID,
  the optional `versionId`, and the optional fragment. A query carrying any
  other DID parameter throws, as does a repeated, valueless, or empty
  `versionId`, or an empty query.

### Changed

- `createResolveVM` (and so `resolveVM`) accepts a versioned `did:webvh`
  verification-method DID URL. It resolves the log with the `versionId`
  selector and dereferences the member from that version's document by the
  document's own id. Previously the query was kept as part of the DID and the
  lookup failed. The URL's DID must be the selected document's id or a DID
  the log has moved from. A URL naming no member rejects for both forms
  (previously the unversioned form could resolve to `null`). The returned
  member is a copy, not a reference into the loaded log. The log is loaded
  once per bare DID within one resolver instance, so the versioned and
  unversioned forms of one DID share a fetch.
- The did-io driver's `get({ url })` honors `?versionId=` and dereferences the
  fragment in the document at that version. Previously the query was dropped
  and the fragment was looked up in the latest document. Unsupported DID
  parameters now throw instead of being ignored.

## 5.12.0 - 2026-10-03

### Changed

- `nextKeyHashes` entries are validated as bare base58btc SHA-256 multihashes
  in `createDID`, `updateDID`, and log resolution. A `did:key` or multikey
  passed in place of its derived hash is rejected with a pointer to
  `deriveNextKeyHash`, instead of producing a log that cannot rotate keys. A
  log carrying malformed `nextKeyHashes` no longer resolves. Ports upstream
  PR #197 (commits `cfe2285`, `e740701`, `fc19ae9`).
- `deriveNextKeyHash` accepts a bare Ed25519 multikey, a `did:key` DID, or a
  `did:key` verification method id, and hashes the bare multikey in all three
  cases. Any other input throws `Invalid next key: <cause>`. Because
  pre-rotation checks derive hashes from `updateKeys`, a pre-rotation log
  whose `updateKeys` are not Ed25519 multikeys now fails with that error.

## 5.11.1 - 2026-09-28

### Changed

- `FetchLike` returns `Pick<Response, 'ok' | 'status' | 'text' | 'json'>`
  instead of a full `Response`: the members the resolver reads. An adapter
  over another HTTP client no longer needs a cast. The global `fetch` still
  satisfies the type.

## 5.11.0 - 2026-09-25

### Added

- `resolveDID` accepts a `fetch` option (type `FetchLike`) that replaces the
  global `fetch` when retrieving the DID log and `did-witness.json`, for
  environments that cannot patch the global (React Native, proxied or
  custom-TLS setups, test harnesses). `fetchLogFromIdentifier` and
  `fetchWitnessProofs` take the same function as an optional second argument.
  Ports upstream PR #195 (commits `d928f40`, `22639b3`).
- `updateDID` and `deactivateDID` accept the same `fetch` option, threaded
  into the resolution of the prior log alongside `witnessProofs`. This is a
  fork extension; upstream exposes the override on resolution only.
- `createDidWebvhDriver` accepts a `fetch` option, forwarded to every
  resolution the did-io driver performs. A did-io caller can override it per
  resolution with `resolveDID({ did, fetch })`; a non-function value is
  reported as `invalidOptions`.
- `createResolveVM` accepts `fetch` and `resolveControlledDid` options, used
  to retrieve a `did:webvh` verification method's DID log (and, for `fetch`,
  its `did-witness.json`). `resolveDID` threads both of its options into the
  default VM resolver. The pair is exported as the `LogSourceOptions` type.

## 5.10.0 - 2026-09-16

### Added

- `deactivateDID` accepts `witnessProofs`, threading them into the resolution
  of the prior log as `updateDID` already did. Omitting the option keeps the
  network fetch of `did-witness.json`; passing `[]` disables it.
- `updateDID` accepts `didDocument`: the complete proposed next DID document,
  which replaces the prior state outright with no merging. Anything omitted is
  dropped. It cannot be combined with the options that replace part of a
  document (`verificationMethods`, `services`, the verification relationships,
  `alsoKnownAs`, `context`); passing both throws. `additionalContext` and
  `alsoKnownAsWeb` compose with it, appending to the authored document's
  `@context` and `alsoKnownAs`. Ports upstream commit `6971e0a`.
- `createDID` applies the same rule: combining `didDocument` with
  `verificationMethods`, `services`, `alsoKnownAs`, `context`, or a
  verification relationship now throws instead of silently ignoring the
  option, which previously produced a DID whose keys were not the ones passed.
- An authored `didDocument` passed to `updateDID` must carry an `id`, and that
  `id` must name either the DID being updated or, on a portable move, the DID
  being moved from. A document naming a third DID was previously hashed,
  signed, and then silently rewritten.
- Authored DID documents passed to `createDID` or `updateDID` must give every
  verification method a non-empty `id` and an explicit `controller`. An
  authored document bypasses fragment synthesis, so neither can be inferred.
  Ports upstream commit `6971e0a`.

### Fixed

- `createDID`, `updateDID`, and `deactivateDID` normalize `updateKeys` given
  as a `did:key:` DID or verification-method id to bare multikeys before the
  entry is prepared. Those forms were previously written verbatim and made
  later resolution fail with "is not authorized to update". Malformed or
  non-Ed25519 keys are rejected before signing.
- Verification methods or a caller-supplied `didDocument` carrying
  `secretKeyMultibase` are rejected instead of warned about and silently
  stripped. Both paths now walk nested material, so a key buried in a
  `ConditionalProof2022` `conditionOr` list no longer reaches the signed
  genesis entry.
- A DID created with the `{DID}` placeholder anywhere in its document was
  unresolvable. `{DID}` was substituted after SCID derivation, so the genesis
  entry was hashed with the literal `{DID}` in it, while resolution rebuilds
  that preimage substituting only `{SCID}`. The two hashes never matched.
  `{DID}` is now substituted before derivation, for an authored `didDocument`
  and for a `services` or `alsoKnownAs` entry alike.
- A portable move left the moved DID document pointing at its former
  identifier. The document `controller`, the `id`/`controller` of every
  verification method, and every string in the `service` array are now
  rewritten to the new DID, covering a service `id` or a `serviceEndpoint`
  that is a DID URL. A self reference is the bare DID or the DID followed by a
  fragment, path, or query; references to any other DID are left alone. Ports
  upstream commit `6971e0a`.
- A parameters-only `updateDID` no longer overwrites the document `controller`
  with the subject DID, which discarded a caller-authored external controller
  on every update.
- Five `expect(...).rejects` assertions in the cryptography and witness tests
  were never awaited and could not fail.

### Changed

- The `did:webvh` driver's `get()` now throws a `DIDResolutionError` whenever
  the resolution metadata carries an error, even if the envelope also holds a
  preserved document. Plain resolution already rejected on an unmet witness
  threshold; this makes the loader-facing contract unconditional. Regression
  tests cover both the clean and unmet-threshold paths.

## 5.9.0 - 2026-09-10

### Added

- `signerFromDidKeySigner(signer)`: builds a `Signer` from a raw-bytes
  `ISigner` whose `id` is already the `did:key:<mb>#<mb>` verification-method
  id, using that id verbatim; refuses any other id shape.

### Changed

- `signerFromExternalKey` and `signerFromDidKeySigner` re-wrap the raw
  signature as a plain `Uint8Array` before multibase-encoding it, so a signer
  returning a Node `Buffer` or a cross-realm view no longer trips the encoder's
  byte check.

## 5.8.0 - 2026-09-05

### Changed

- Port upstream #170 and controlled-DID hook.

## 5.7.0 - 2026-09-04

### Added

* `resolveDID` accepts a `resolveControlledDid` option: an async callback that
  supplies the log for a DID the resolver controls, skipping the HTTPS fetch.
  Returning `undefined` falls back to fetching. Ported from upstream 7a482c8
  and 82719f7; the accompanying `getFileUrl` rename was not adopted.

### Changed

* `requestedDid` is no longer part of the public `ResolutionOptions`; it is
  set internally by `resolveDID`. Ported from upstream 7533576 (PR #170).

## 5.6.1 - 2026-08-29

### Fixed

* `canonicalizeStrict` (and so entry hashing) no longer rejects an input that
  reaches the same object or array from two places -- one instance referenced
  twice, not two equal copies. The circular-reference check tracked every
  value ever visited rather than the current recursion path, so an ordinary
  acyclic graph -- a signed zcap whose proof carries the same `@context` array
  instance as the document, embedded in a log entry -- threw
  `Canonicalization input contains circular references`. Such an input now
  hashes as its JSON round trip does; a value that genuinely contains itself
  still throws.

## 5.6.0 - 2026-08-26

### Added

* Resolution meta now includes `versionTime` (the resolved entry's timestamp)
  and `ttl` (the spec's cache-lifetime parameter). `ttl` is typed on
  `DIDLogEntry.parameters`, carried forward across entries like `watchers`,
  and reported as a number of seconds; when the log never sets it (or sets it
  to `null`), the spec default of 3600 is reported. Ports upstream `79d37f1`
  (plus its tests `7392e53`, `751d647`), with the type corrected from
  upstream's string coercion to the spec's unsigned integer.

### Fixed

* Resolving a deactivated DID with a historical selector (`versionId`,
  `versionTime`, or `versionNumber`) now returns the historical document with
  `deactivated: true` in the meta. Deactivation is DID-global state, so it
  previously read `false` at historical versions. Ports upstream `708e67f`.

## 5.5.1 - 2026-08-22

### Changed

* `json-canonicalize` bumped from the pinned 2.0.0 to 3.0.0 (the intact
  release after the broken 2.0.1 publish).

## 5.5.0 - 2026-08-16

### Changed

* Ed25519 multikey decoding (`decodeEd25519Multikey`, the witness DID key
  check) now delegates to `decodeMultikey` from
  `@interop/data-integrity-core/multihash` instead of comparing the
  `0xed 0x01` header by hand. Two deliberate tightenings follow: the key must
  now be exactly 32 bytes (previously unchecked), and a multikey must be
  base58btc (`z`) multibase -- `u` base64url is no longer accepted. The
  refusal message is now the shared codec's (`Unexpected multikey codec: ...`)
  rather than `multiKey doesn't include ed25519 header (0xed01)`; the witness
  check keeps its own `Witness DID key type must be Ed25519 (multicodec
  0xed01): ...` message.
* `decodeMultikey` and `MultikeyCodec` are re-exported from
  `src/utils/multiformats.ts` alongside the multihash codec.
* Bumped `@interop/data-integrity-core` to `^8.7.1`, which is where
  `decodeMultikey` and `MultikeyCodec` ship.

### Removed

* The internal `isEd25519Multikey` helper; it had no callers left and was not
  part of the package's export surface.

## 5.4.1 - 2026-08-16

### Changed

* Pin `json-canonicalize` to exactly 2.0.0: the 2.0.1 publish is broken (its
  dist files are missing), and the pin keeps consumers resolving through this
  package from picking it up.

## 5.4.0 - 2026-08-15

### Added

* `BASE_CONTEXT` is now exported from the package index.
* New additive `additionalContext` option on `createDID`/`updateDID`: an array
  of context entries appended after `BASE_CONTEXT` on create (or after the
  supplied `didDocument`'s own `@context`), and after the carried-forward
  `@context` on update, deduplicated (strings by value, objects by JSON
  serialization). It is mutually exclusive with `context`, which remains the
  full-override escape hatch; passing both throws. No document bytes change:
  the result matches what `context: [...BASE_CONTEXT, extra]` already produced.

### Changed

* Documented the `context` option's semantics on both interfaces: it replaces
  the document's `@context` wholesale, and `updateDID` without it preserves the
  prior entry's context, falling back to `BASE_CONTEXT` only when the document
  never had one.

## 5.3.0 - 2026-08-15

### Changed

* The multihash codec (`MultihashAlgorithm`, `createMultihash`,
  `decodeMultihash`) now comes from `@interop/data-integrity-core/multihash`
  (`^8.6.0`) and is re-exported from `src/utils/multiformats.ts`; the local
  implementation is gone. Byte behavior is unchanged; varint decoding is
  stricter (overlong and oversized varints are rejected) and decoding refuses
  trailing bytes after the digest.

### Removed

* `DIGEST_LENGTHS` is no longer exported (it had no consumers outside the
  module; the shared codec keeps it internal).

## 5.2.0 - 2026-08-09

### Changed

* **BREAKING:** `documentStateIsValid` now takes an options object
  (`documentStateIsValid(entry, { updateKeys, verifier, resolveVM })`) and does
  entry-proof verification only. The `witness` argument and the
  `skipWitnessVerification` flag are gone; witness-parameter validation lives
  with the callers that own it.
* **BREAKING:** `countVerifiedWitnessApprovals` is now
  `countVerifiedWitnessApprovals(witnessProofs, witness, { verifier, resolveVM,
  threshold?, proofVerificationCache? })`; the unused log-entry argument was
  dropped. It can stop counting at `threshold` and memoize identical
  `(versionId, proofValue)` verifications across checks.
* **BREAKING:** The default verification-method resolver `resolveVM` moved out
  of `utils` into its own method-layer module and is now exported from the
  package root (along with a `createResolveVM` factory); `documentStateIsValid`
  and witness verification receive it via the new `resolveVM` resolution option
  (defaulted automatically by `resolveDID`/`resolveDIDFromLog` and the write
  operations). Repeated `did:webvh` verification-method resolutions are
  memoized within a single resolution; nothing is cached across resolutions,
  so key rotations are always picked up.
* **BREAKING:** `validateWitnessParameter` no-ops on an absent or empty witness
  parameter instead of throwing `Witness list cannot be empty`; callers no
  longer guard it.
* **BREAKING:** Removed the legacy `witnesses`/`witnessThreshold` entry
  parameter wire format (a v0.5 shape; this fork only supports v1.0). A log
  entry carrying the legacy shape is now rejected during resolution (fail
  closed) rather than resolving with its witness requirement silently ignored.
  Removed the `WitnessParameterResolution` type and
  `normalizeWitnessThreshold`; `resolveWitnessParameter` normalizes
  `threshold` to a number at the parse boundary, so
  `DIDResolutionMeta.witness` is a plain `WitnessParameter`.
* **BREAKING:** `updateDID` generates the parallel `did:web` document only when
  the new `alsoKnownAsWeb: true` option is passed (it also appends the
  `did:web` alias), instead of sniffing `did:web:` aliases in the document.
  When the updated document carries the parallel `did:web` alias but
  `alsoKnownAsWeb` was not passed, `updateDID` warns that no `webDoc` was
  generated, so publishers migrating from the sniffing behavior notice instead
  of silently serving a stale `did:web` document.
* **BREAKING:** Removed `countWitnessApprovals` (unverified-proof counter),
  `createSCID` (identity function), `createHashHex`, `readLogFromDisk`,
  `encodeMultihashWithMultibase` (alias of `multibaseEncode`), the
  `previousLogEntryHash` and `latestVersionId` resolution-meta fields, the
  `SignDIDDocInterface` type, and the `METHOD_PARAMETER_KEYS` constant.
* **BREAKING:** Public operations no longer write DID logs to `./test/logs/`
  when `NODE_ENV=test`; `src/config.ts` and the `test:log` script were removed.
* A witness threshold failure is now signaled by a typed, exported
  `WitnessThresholdError` instead of an internal callback-set flag, and
  resolution no longer writes fetched witness proofs back into the caller's
  options object.
* Resolution-selector validation is centralized in the new exported
  `validateResolutionSelectors`, applied identically to `resolveDID` and the
  in-memory `resolveDIDFromLog` path (`verificationMethod` + `versionTime`
  remains a supported combined selector).
* A genesis entry missing `scid` or `updateKeys`, and a pre-rotation entry
  missing `updateKeys`, are now rejected with explicit validation errors
  instead of flowing `undefined` into resolution state.
* A genesis entry's `witness` parameter is now validated during resolution
  (threshold bounds, did:key Ed25519 witness ids, no duplicates), the same
  checks previously applied only to subsequent entries; a log whose first
  entry declares an invalid witness parameter no longer resolves.
* The write path (create/update/deactivate) and the resolver now derive
  resolution meta through one shared reducer, so both report identical values
  for the same log.
* Duplicate identifier parsing, the localhost-http exception, alias appending,
  the eddsa-jcs-2022 signing-input construction, the Ed25519 multikey decode,
  the proof-shape check, and the prerotation predicate each collapsed to a
  single shared implementation. The witness verify path now validates the
  Ed25519 multikey prefix (previously only a 34-byte length check).
* Two conflicting-selector / fragment-guard error messages changed wording:
  `did:webvh identifier must not include query or fragment components` is now
  `Address input must not include query or fragment components`, and
  version-prefix messages render the numeric version.
* `newKeysAreInNextKeys` resolves to `void` instead of `true`.
* `UpdateDIDInterface`/`DeactivateDIDInterface`/`ResolutionOptions` now declare
  all accepted options (`services`, `address`, `paths`, `updateKeys`,
  `witnessProofs`, ...); `CreateDIDInterface` declares `method`.
  `CreateDIDResult`/`UpdateDIDResult` share one `DIDOperationResult` shape.
* `createDIDDoc` is synchronous and returns the document directly (previously
  `Promise<{ doc }>`); `prepareGenesisEntry`/`prepareUpdateEntry`/
  `prepareDeactivationEntry` return the entry directly.

### Fixed

* `updateDID` no longer ignores explicit `capabilityDelegation` /
  `capabilityInvocation` overrides (the other three relationship overrides
  already applied; all five now apply uniformly).

### Added

* `priorMeta` option on `updateDID`/`deactivateDID`: opt-in trusted prior
  state that skips the full log re-resolution (previously O(n^2) signature
  verifications over a DID's lifetime); full re-resolution stays the default.
* `selfVerify: false` option on create/update/deactivate to skip the post-sign
  self-verification (default remains on).
* `parseDidWebvhIdentifier` is exported from the package root.

### Performance

* Removed redundant work throughout the hot paths: single-traversal strict
  canonicalization, one cache-key serialization per `deriveHash`, one
  `structuredClone` of the resolved document per resolution (previously one
  per log entry), memoized + threshold-bounded + concurrent witness proof
  verification, and per-resolution memoization of verification-method
  resolutions.

## 5.1.0 - 2026-08-07

### Added

* Exported the generic log kernel from the package root, so a non-DID
  hash-linked log profile can consume the entry format without a fork:
  * `verifyEntryProofs(entry, { verifier, authorize, resolveVM })` -- the
    proof-verification core of `documentStateIsValid` with the two
    method-specific decisions injected: the authorization rule (`authorize`,
    throws to refuse a signing key) and verification-method resolution
    (`resolveVM`). The fixed proof shape (`DataIntegrityProof` /
    `assertionMethod` / `eddsa-jcs-2022`, Ed25519 multikey) stays in the
    kernel. `documentStateIsValid` is now one caller of it, supplying the
    webvh `updateKeys` rule and did:key/did:webvh VM lookup; its signature
    and behavior are unchanged.
  * `canonicalizeStrict` and `deriveHash` -- the JCS canonicalization and
    the base58btc SHA-256-multihash entry hash.
  * `buildVersionId(versionNumber, entryHash)` (new helper, now used
    internally for every `versionId` construction) and its parsing
    counterpart `parseAndValidateVersionId`.
  * The chain assertions `hashChainIsValid` and `scidIsFromHash`.

## 5.0.0 - 2026-07-29

### Changed

* **BREAKING:** Removed the `createProof` export. Data Integrity proof
  construction is now split into two composable helpers, both exported from the
  package root: `createDataIntegrityProofTemplate(options)`, which builds a proof
  template from explicit values (`verificationMethod`, and optional `created`,
  `proofPurpose`, and `id`), and `signDataIntegrityProof(document, template,
  signer)`, which signs a document against a template and returns a complete
  `DataIntegrityProof`. Replace `createProof(vmId)` with
  `createDataIntegrityProofTemplate({ verificationMethod: vmId })`, then sign with
  `signDataIntegrityProof`.
* `createWitnessProof` now takes only `proofValue` from a custom signer's
  returned proof; the template is authoritative for every other field. A signer
  that previously overrode `verificationMethod`, `created`, or supplied an `id`
  in its returned proof no longer affects the emitted witness proof.
* Witness proof `created` timestamps are now emitted at whole-second precision
  (previously millisecond precision), matching DID log entry proofs.
* Renamed two proof error messages: `Witness proof is missing verificationMethod`
  is now `Data Integrity proof is missing verificationMethod`, and the sibling
  missing-`proofValue` error raised during proof signing is now `Data Integrity
  proof is missing proofValue`.
* **BREAKING:** Removed the `controller` option from the public `createDID` and
  `updateDID` interfaces (`CreateDIDInterface`, `UpdateDIDInterface`). The
  controller/`id` of a DID document is now derived solely from the SCID and the
  resolved location (address plus path segments); a caller-supplied `controller`
  can no longer override the constructed identifier. Remove any `controller`
  values passed to these functions.
* `updateDID` now validates the method-specific path segments of the new DID
  location (from `address`/`paths`) before constructing the identifier,
  rejecting dot-segments and decoded/encoded slashes within a single segment.
  This closes a gap where an update could smuggle such segments into the
  identifier even though `createDID` already validated them.
* `getBaseUrl` and `getFileUrl` now require a full `did:webvh` identifier as
  input. Previously they accepted any address form (a bare domain string or an
  `https://` URL); such inputs are now rejected with `... must be a valid
  did:webvh identifier`. Pass the `did:webvh:...` identifier instead.
* **BREAKING:** Created DID documents no longer include empty
  verification-relationship arrays (`authentication: []`, `assertionMethod: []`,
  etc.); empty arrays are now omitted, matching upstream. Because the document
  state is hashed into the SCID, inputs that previously produced such empty
  arrays now generate a different SCID. Existing published logs are unaffected
  and continue to resolve.

### Fixed

* `deactivateDID` on a DID with active pre-rotation previously produced a log
  that failed resolution with `Invalid update key ... Not found in
  nextKeyHashes ...`, permanently bricking the DID. It now mirrors `updateDID`:
  `updateKeys` (the pre-committed keys) must be provided while pre-rotation is
  active (otherwise it throws `updateKeys must be provided while pre-rotation
  is active`), the provided keys are validated against the prior
  `nextKeyHashes` at deactivation time, and the deactivation entry carries
  `nextKeyHashes: []` to close the rotation. The returned metadata now reports
  `prerotation: false` for the deactivated DID.
* `normalizeVMs` now points every verification-relationship entry at the same id
  that was materialized into `verificationMethod`. Previously a verification
  method supplied with neither an `id` nor a `publicKeyMultibase` received a
  freshly generated random id in the relationship arrays, so its relationship
  reference pointed at a fragment absent from `verificationMethod`.

## 4.0.0 - 2026-07-17

(Tracking upstream `3.0.0@2f795b1b3b8b4ad0dbcab6ca1cf19f062f1b0905`)

### Added

* Added `src/resolver-result.ts`: resolution error classification and spec
  result mapping. Exports `mapErrorToCode` (classifies thrown errors into
  resolution error codes: HTTP 404 / missing log to `notFound`; non-404 HTTP
  statuses and network/transport failures to `internalError`; everything else
  to `invalidDid`), `validateSingleVersionSelector` (rejects conflicting
  `versionId`/`versionTime`/`versionNumber` selectors as a structured
  `invalidOptions` failure), `toErrorMeta`/`toErrorResult` (RFC 9457
  `problemDetails` per code), `toResolutionResult` (maps this package's
  `{ did, doc, meta }` core result to a DID Resolution Result envelope,
  `IDIDResolutionResult`, splitting document metadata from
  resolution-process metadata and preserving a resolved document that
  accompanies a warning-level error), `WEBVH_ERROR_TYPES` (did:webvh
  resolution-error registry URIs), and the `WebvhDocumentMetadata` /
  `ResolutionOptionsError` types. Adapted from upstream commits
  [`709b462`](https://github.com/decentralized-identity/didwebvh-ts/commit/709b462),
  [`3163f59`](https://github.com/decentralized-identity/didwebvh-ts/commit/3163f59),
  [`415a7e3`](https://github.com/decentralized-identity/didwebvh-ts/commit/415a7e3),
  and [`a2080de`](https://github.com/decentralized-identity/didwebvh-ts/commit/a2080de).
* The did-io driver (`createDidWebvhDriver`) now also implements the optional
  `resolveDID()` driver operation: non-throwing, spec-shaped resolution
  returning an `IDIDResolutionResult` envelope built natively from the core
  result (preserving webvh document metadata such as `scid` and `updateKeys`),
  with support for `versionId`/`versionNumber`/`versionTime` selectors
  (`versionTime` accepts a `Date` or a datetime string).

### Changed

* **BREAKING**: `resolveDID` now returns a DID Resolution spec result envelope
  (`IDIDResolutionResult` from `@interop/data-integrity-core`:
  `{ didDocument, didResolutionMetadata, didDocumentMetadata }`) instead of
  this package's `{ did, doc, meta }` core shape. On success,
  `didResolutionMetadata.contentType` is `application/did+ld+json` and webvh
  document state (`versionId`, `scid`, `updateKeys`, `nextKeyHashes`,
  `prerotation`, `witness`, etc.) is on `didDocumentMetadata`; on failure,
  `didDocument` is `null` and the reason is on `didResolutionMetadata.error` /
  `problemDetails`. Migration: `result.doc` becomes `result.didDocument`,
  `result.meta.error` becomes `result.didResolutionMetadata.error`,
  `result.did` becomes `result.didDocument?.id`, and document-state reads move
  to `result.didDocumentMetadata`. `resolveDIDFromLog` deliberately keeps the
  flat `{ did, doc, meta }` shape (it serves DID-management tooling acting on
  log state, not spec resolution); use `toResolutionResult()` to convert its
  result to an envelope when relaying one.
* **BREAKING**: Replaced the `DidResolutionError` enum with a spec-accurate
  string-literal union type (`'invalidDid' | 'invalidDidUrl' |
  'invalidOptions' | 'notFound' | 'internalError'`), aligned with the shared
  `IDIDResolutionErrorCode` vocabulary in `@interop/data-integrity-core`
  (now a runtime dependency). The enum's value export is gone; compare
  `meta.error` against the string literals instead. The two codes this
  package actually emitted (`notFound`, `invalidDid`) had those exact string
  values already, so serialized output is unchanged for them; the nine other
  enum members (SCREAMING_CASE, never emitted) are removed. `ProblemDetails`
  is now an alias of the shared `IProblemDetails`.
* **BREAKING**: `resolveDID` now classifies failures with the refined error
  model: non-404 HTTP statuses and network/transport failures report
  `meta.error = 'internalError'` (previously `'invalidDid'`), 404s and
  missing logs report `'notFound'` (previously matched on any "404"/"not
  found" substring, which validation errors could spoof), and conflicting
  version selectors are rejected up front as `'invalidOptions'` with a
  did:webvh registry `problemDetails.type` (previously passed through to
  selector precedence).
* The did-io driver's `get()` now throws `DIDResolutionError` (from
  `@interop/data-integrity-core`, carrying `code` and `problemDetails`)
  instead of a plain `Error`, so document-loader callers can branch on the
  failure class (e.g. `notFound` vs `internalError`) instead of
  string-matching messages.
* Removed the remaining `as unknown as VerificationMethod[]` cast in
  `normalizeVMs` (`src/utils.ts`) by typing the mapped array explicitly and
  normalizing a null `did` controller fallback to `undefined`. Internal
  type-safety refactor; no behavior change. Ported from upstream commit
  [`af200eb`](https://github.com/decentralized-identity/didwebvh-ts/commit/af200eb).

## 3.7.2 - 2026-07-12

### Removed

* Removed internal dead code left over from machinery this fork previously
  deleted: `config.getVerificationMethods`, `writeVerificationMethodToEnv`
  (`src/utils.ts`), and the `createBuffer` / `bufferToString` helpers in
  `src/utils/buffer.ts` (only `concatBuffers` remains). None of these were
  exported from the package, so the public API is unchanged. Supersedes
  upstream commits
  [`c8c60e5`](https://github.com/decentralized-identity/didwebvh-ts/commit/c8c60e5),
  [`29be4c7`](https://github.com/decentralized-identity/didwebvh-ts/commit/29be4c7),
  [`4019589`](https://github.com/decentralized-identity/didwebvh-ts/commit/4019589),
  and
  [`a1a1ad1`](https://github.com/decentralized-identity/didwebvh-ts/commit/a1a1ad1),
  which refactored the same code instead of removing it.

## 3.7.1 - 2026-07-12

### Changed

* Replaced the hand-rolled base58btc encoder/decoder in
  `src/utils/multiformats.ts` with `base58` from `@scure/base` (already a
  dependency). Behavior is unchanged apart from the error message thrown on
  invalid input characters. Ported from upstream commits
  [`25882fc`](https://github.com/decentralized-identity/didwebvh-ts/commit/25882fc)
  and
  [`603be84`](https://github.com/decentralized-identity/didwebvh-ts/commit/603be84).
* Updated the example resolver (`examples/express-resolver.ts`) to Express 5,
  adopting the new `*splat` wildcard route syntax, and bumped `express` /
  `@types/express` in `examples/package.json`. Ported from upstream
  [PR #140](https://github.com/decentralized-identity/didwebvh-ts/pull/140).

### Fixed

* Repaired the `examples/signer.ts` example: it imported base58btc from
  `multiformats`, which is not a dependency of `examples/` (now uses the
  library's own `multibaseEncode`), and passed a `did:key:...#fragment` string
  as an update key where the library expects a bare multikey, so the example
  failed at runtime. Also resolved latent type errors in `examples/`.

## 3.7.0 - 2026-07-09

### Changed

* **BREAKING**: Removed the deprecated `domain` option from `createDID()` and
  `updateDID()`. Use `address` instead, which accepts the same `host` /
  `host:port` forms plus `https://...` URLs and `did:webvh:...` identifiers.
  `createDID()` called without an `address` now throws
  `Address must be provided`. Ported from upstream
  [PR #141](https://github.com/decentralized-identity/didwebvh-ts/pull/141).
* **BREAKING**: Removed the deprecated `createSigner()` export. It has thrown on
  every call since it was deprecated; implement `Signer` (for example by
  extending `AbstractCrypto`) and use `createDocumentSigner()` instead. Ported
  from upstream
  [PR #141](https://github.com/decentralized-identity/didwebvh-ts/pull/141).
* **BREAKING**: Removed the legacy aliases `LegacyNotFound`, `LegacyInvalidDid`,
  and `LegacyInvalidDidDocument` from the `DidResolutionError` enum. Ported from
  upstream
  [PR #141](https://github.com/decentralized-identity/didwebvh-ts/pull/141).
* Moved the optional `updated` timestamp option for `updateDID()` onto the
  `UpdateDIDInterface` type, where it is now documented as intended for
  deterministic test and migration flows. Behavior is unchanged: an explicit
  timestamp is still validated for ISO 8601 compliance and clock skew, and is
  generated internally when omitted. Ported from upstream
  [PR #146](https://github.com/decentralized-identity/didwebvh-ts/pull/146).

## 3.6.0 - 2026-07-05

Additive API ergonomics surfaced by the first real downstream consumer
integration. No breaking changes.

### Added

* The core API now defaults `verifier` to `defaultWebvhLogVerifier` (Ed25519
  over `@noble/curves`). `createDID`, `updateDID`, `resolveDID`,
  `resolveDIDFromLog`, and `deactivateDID` no longer require a `verifier` --
  pass one only to bring your own crypto. `defaultWebvhLogVerifier` moved to a
  new `src/verifier.ts` module (re-exported from `src/driver.ts` for
  compatibility) and is now exported from the package root.
* `signerFromExternalKey({ publicKeyMultibase, sign })` -- a `Signer` factory
  for external signing primitives (KMS, HSM, WebCrypto, hardware wallets). It
  prepares the signing input, base58btc-multibase-encodes the signature, and
  emits the load-bearing `did:key:<pkm>#<pkm>` verification-method id the
  resolver requires.
* New `vmIdFragment?: 'short' | 'multibase'` option on `createDID` / `updateDID`
  (default `'short'`, the existing last-8-chars behavior). `'multibase'` emits a
  self-describing `#<publicKeyMultibase>` verification-method fragment.
* Re-exported log and URL utilities so consumers stop reimplementing the
  canonical mappings: `readLogFromString`, `getBaseUrl`, `getFileUrl`,
  `convertWebvhIdToWebId`, plus a new `logToJsonlString` serializer (inverse of
  `readLogFromString`).
* Exported the SCID placeholder from the root as `SCID_PLACEHOLDER` (restores
  symmetry with the already-exported `DID_PLACEHOLDER`).

### Changed

* The `deriveHash` memo cache is now bounded (FIFO eviction at 500 entries),
  preventing unbounded growth in long-lived processes such as resolver servers.
  No behavior change.

### Documentation

* Documented `updateDID`'s overlay semantics (which fields are always
  re-derived vs. preserved unless supplied) on the function and in the README --
  the load-bearing contract for key-only rotation updates.
* Documented that `deriveNextKeyHash` returns the spec's bare base58btc
  multihash, NOT `z`-prefixed multibase, and must not be multibase-encoded.

## 3.5.4 - TBD

### Fixed

* Realm-safe bytes: dropped the Node `Buffer` fast paths from `concatBuffers`,
  `createBuffer`, and `bufferToString` in `src/utils/buffer.ts`, keeping only
  the realm-agnostic pure-JS / `@scure/base` / `TextEncoder` paths. Under
  dual-realm runtimes (e.g. vitest + jsdom) a `Buffer`-derived value fails
  `instanceof Uint8Array` inside `@noble/curves`, which surfaced as a spurious
  `Proof 0 failed verification` on every `createDID` self-verify. Plain Node and
  real browsers were unaffected; the pure-JS paths cost only microseconds on
  functions that are nowhere hot.
* Narrowed the catch-all in `defaultWebvhLogVerifier`: a clean signature
  mismatch still returns `false`, but programming errors (wrong types or
  lengths, cross-realm `Uint8Array`s) now propagate instead of being masked as a
  misleading verification failure.

## 3.5.3 - 2026-06-27

### Fixed

* Browser/Vite compatibility: base64 and base64url encoding now go through
  `@scure/base` (`base64` / `base64urlnopad`) instead of Node's `Buffer`. This
  removes the only unguarded `Buffer` reference in `src/` -- `encodeBase64Url`
  in `src/utils/multiformats.ts`, reachable from the public `multibaseEncode()`
  -- which threw `Buffer is not defined` in browser bundles that do not polyfill
  Node built-ins. The `base64` branch of `createBuffer` / `bufferToString` in
  `src/utils/buffer.ts` was unified onto `@scure/base` as well, dropping its
  `atob`/`btoa` browser fork. Adds `@scure/base` as a runtime dependency.
* `src/utils/buffer.ts` now selects the Node `Buffer` fast path via
  `typeof Buffer !== 'undefined'` instead of sniffing for `window`. Web/Service
  Workers have neither `window` nor `process`, so the old check misrouted them
  to the `Buffer` branch and threw; they now use the pure-JS path like any other
  non-Node runtime. This also removes `buffer.ts`'s dependency on `config`
  (eliminating a `buffer` to `config` import cycle).

## 3.5.2 - 2026-06-26

### Fixed

* Witness proof verification now hashes each witness proof against its own
  `versionId` (the value the witness actually signed in `did-witness.json`)
  rather than the target log entry's `versionId`. This restores the spec's
  cumulative-approval rule -- a later proof approves all prior entries -- so a
  pruned `did-witness.json` resolves instead of failing with `Witness threshold
  not met`. Ported from upstream
  [`7c97a7a`](https://github.com/decentralized-identity/didwebvh-ts/commit/7c97a7a3ed55459dc6e776f8bdc70171d38d52f1).
* A witness-list change is now governed by the *previous* list, not the new one.
  Per spec a replaced/reduced witness list activates only after its defining
  entry is published, so that entry must be witnessed by the prior list
  (activation from `{}` is the one immediate case). `getRequiredWitnessForEntry`
  now checks the previous list first. Ported from upstream
  [`7c97a7a`](https://github.com/decentralized-identity/didwebvh-ts/commit/7c97a7a3ed55459dc6e776f8bdc70171d38d52f1).
* `updateDID` now appends the prior DID to the new document's `alsoKnownAs` when
  a portable DID moves to a new location (`controller !== lastEntryDid`), keeping
  the old identifier discoverable. Completes the portable-move support added in
  3.3.0. Ported from upstream PR
  [#133](https://github.com/decentralized-identity/didwebvh-ts/pull/133)
  (commits `46c494e`, `dcd8393`).

## 3.5.1 - 2026-06-25

### Fixed

* `createNextVersionTime` now keeps `versionTime` strictly increasing when
  consecutive entries land in the same wall-clock second. Since `versionTime` is
  trimmed to whole seconds (3.4.0+), a rapid create-then-update produced an equal
  timestamp that the resolver rejects (`versionTime for version 'N' must be
  greater than previous entry time`). It now bumps a colliding `now` to
  `previous + 1s`, and the `requestedVersionTime` branch compares the formatted
  (whole-second) value so a sub-second request that trims down to the previous
  second is rejected rather than emitting a collision. Restores parity with
  canonical upstream `didwebvh-ts` (the `previous + 1000` fallback was dropped in
  the 3.4.0 whole-second port).

## 3.5.0 - 2026-06-25

### Added

* `@interop/did-method-webvh/driver` subpath export with `createDidWebvhDriver()`
  -- a did-io-compatible `{ method, get }` driver for JSON-LD document loaders
  (e.g. `@interop/security-document-loader`'s `CachedResolver`). It resolves
  `did:webvh` DIDs and dereferences `did#fragment` verification methods over
  `resolveDID`, with fragment dereferencing inlined (no `@interop/did-web-resolver`
  dependency) and the did-io driver shape implemented as a plain literal (no
  `@interop/did-io` dependency). History-log proofs are verified with a
  caller-supplied `verifier`, defaulting to the new `defaultWebvhLogVerifier`
  (Ed25519 over `@noble/curves`), so the core stays crypto-agnostic. The root
  export is unchanged -- resolver-only consumers pull none of the driver code.
* `@noble/curves` dependency, reachable only via the `/driver` subpath.

### Changed

* Removed the hand-rolled `deepClone` helper from `src/utils.ts` in favor of the
  global `structuredClone` (available on all supported runtimes, including React
  Native 0.75+). All call sites in `src/utils.ts` and
  `src/method_versions/method.v1.0.ts` now use `structuredClone`; behavior is
  unchanged (it preserves `Date` instances, the one case the old helper
  special-cased).
* `versionTime` is now trimmed to whole-second accuracy (`createDate` in
  `src/utils.ts` drops sub-second milliseconds), and `updateDID` uses the real
  wall-clock time instead of auto-bumping to `previous + 1ms` when no `updated`
  is supplied (`createNextVersionTime` in `src/utils/iso8601-datetime.ts`).
  Ports upstream `12244b0`. Tests that chain rapid sequential `updateDID` /
  `deactivateDID` calls now thread an explicit `updated` via a new `nextSecond`
  test helper (`test/utils.ts`) and wait for a second boundary before
  re-deactivation (ports upstream `053ff0c` and `c759c43`; the latter's
  `Bun.sleep` is translated to `setTimeout` for this de-Bunned fork).
* Condensed the controller-computation comment in
  `src/method_versions/method.v1.0.ts` (ports upstream `3f20a7f`).
* Tightened type safety in `src/utils.ts`: genericized
  `replaceValueInObject<T>`, widened `deriveHash` / `getCachedHash` /
  `setCachedHash` inputs from `any` to `unknown`, and typed `normalizeVMs`,
  `isNodeEnvironment`, and `findVerificationMethod` without `any`. Removed the
  unused deprecated `clone` export. Flipped Biome's `noExplicitAny` from `off`
  to `error` for `src/` and `test/` (the `examples/` / `scripts/` override stays
  `off`), and removed the remaining explicit `any`s from the test suite to
  satisfy it. Ports the library-side portion of upstream `e58fe36` (its
  `src/cli.ts` changes are N/A for this fork).
* Replaced the remaining `as unknown as DIDLogEntry` / `as unknown as DIDLog`
  double-casts in `test/cryptography.test.ts` and `test/features.test.ts` with
  properly typed `DIDLogEntry` objects (full `versionId` / `versionTime` /
  `parameters` / `state` shape and a `proof: [...]` array). Ports the remaining
  applicable portion of upstream `988cf46`; most of that commit's `any`
  removals were already done in this fork's `e58fe36` pass, and its
  `test/cli-e2e.test.ts` change is N/A.

## 3.4.0 - 2026-06-25

### Removed

* Implicit `#files` / `#whois` service injection. `resolveDIDFromLog` no longer
  appends default `#files`/`#whois` services to resolved DID documents, and
  `generateParallelDidWeb` no longer injects them into the parallel `did:web`
  document -- both now pass the DID document's `service` array through
  unmodified. Dropped the now-unused `serviceFragmentExists` helper from
  `src/utils.ts` and the `ServiceFragment` enum plus
  `SERVICE_TYPE_RELATIVE_REF`, `SERVICE_TYPE_LINKED_VP`, and `CONTEXT_LINKED_VP`
  constants from `src/constants.ts`.

## 3.3.0 - 2026-06-24

### Added

* `src/utils/iso8601-datetime.ts` with strict, calendar-correct ISO8601
  validation (`ISO8601_DATETIME_REGEX`, `parseUtcIso8601VersionTime`,
  `validateUtcIso8601NotInFuture`, `createNextVersionTime`). `versionTime` values
  must now be UTC (`Z` or `+00:00`) with full calendar correctness (leap years,
  per-month day ranges). Ported from upstream PRs
  [#120](https://github.com/decentralized-identity/didwebvh-ts/pull/120) and
  [#121](https://github.com/decentralized-identity/didwebvh-ts/pull/121).
* `validateMethodSpecificPathSegments` and `parseDidWebvhIdentifier` (the latter
  returning a structured `{ scid, didDomainComponent, paths, locationKey }`) in
  `src/utils.ts`. Ported from upstream PR
  [#120](https://github.com/decentralized-identity/didwebvh-ts/pull/120).
* SCID multihash algorithm enforcement: SCIDs must use SHA-256 (multihash code
  `0x12`); other algorithms are rejected in `scidIsFromHash`. Ported from
  upstream PR
  [#121](https://github.com/decentralized-identity/didwebvh-ts/pull/121).
* `serviceFragmentExists` in `src/utils.ts`, matching both `#files`/`#whois`
  fragment form and the absolute `did:webvh:...#files` form when deciding whether
  to inject implicit services. New method-version constants in
  `src/constants.ts` (`METHOD_VERSION_1_0`, `METHOD_PROTOCOL_V1_0`,
  `METHOD_PARAMETER_KEYS`, `ServiceFragment`, service-type/context/error-type
  constants). Ported from upstream PR
  [#121](https://github.com/decentralized-identity/didwebvh-ts/pull/121).
* `requestedDid` resolution option: when set, resolution fails unless some log
  version's `state.id` matches it. Threaded through `resolveDID`. Ported from
  upstream PR
  [#121](https://github.com/decentralized-identity/didwebvh-ts/pull/121).
* `address` and `paths` options on `updateDID` (for parity with `createDID`). A
  portable DID can now move to a new location: the controller is rebuilt from the
  requested `address`/`domain`/`paths` while preserving the SCID. Re-passing a
  bare domain on a pathed DID preserves the prior paths instead of dropping them.
  Ported from upstream PR
  [#127](https://github.com/decentralized-identity/didwebvh-ts/pull/127).

### Changed

* Ported straggling runtime type-safety hardening from upstream to `src/utils.ts`:
  `validateDidKeyMultibase` now extracts the caught error message defensively
  (`error instanceof Error ? error.message : String(error)`); `resolveVM` throws
  a "not found" error when `resolveDIDFromLog` yields no document instead of
  passing it on; `findVerificationMethod` is typed `(doc: DIDDoc, ...)` and guards
  relationship-array entries against non-objects; and `writeVerificationMethodToEnv`
  guards the decoded env payload with `Array.isArray` before reuse.
* Implicit `#files`/`#whois` services now reference the `SERVICE_TYPE_RELATIVE_REF`,
  `SERVICE_TYPE_LINKED_VP`, and `CONTEXT_LINKED_VP` constants from
  `src/constants.ts` instead of hardcoded string literals, matching upstream.
* `updateDID` parameter and DID-document handling now match upstream:
  - Sparse updates preserve prior DID document state: the previous entry's
    `state` is carried forward and only the fields an update actually supplies
    (`verificationMethods`, `services`, `authentication`, `assertionMethod`,
    `keyAgreement`, `alsoKnownAs`) are overlaid, instead of rebuilding the
    document from scratch. Ported from upstream
    `keep prior DIDDoc state with sparse updateDID() calls` (commit `1459ed6`).
  - `updateKeys` is omitted from an update entry's `parameters` when unchanged
    and not under active pre-rotation (and inherited from the prior entry while
    pre-rotation is active), rather than always being written; resolution tracks
    it via the presence of the key. `nextKeyHashes` is likewise only written
    when explicitly supplied, so an omitted value inherits the prior
    pre-rotation state. Ported from upstream `track updateKeys` (commit
    `5bc85bf`).
  - Pre-rotation key commitment is now enforced at write time: `updateDID`
    rejects an omitted `updateKeys` while pre-rotation is active
    (`updateKeys must be provided while pre-rotation is active`) and rejects
    update keys not committed in the prior entry's `nextKeyHashes`
    (`Invalid update key`) before the entry is produced, in addition to the
    existing read-time check. Ported from upstream
    `enforce pre-rotation key commitment` (commit `b40eb06`).
* Type-safety hardening across the public surface (no behavior change). `Signer`
  and `SigningInput` are now generic over a `SignableDocument` union;
  `createDocumentSigner` is generic and returns `TDocument & { proof }`;
  `VerificationMethod.publicKeyJwk` is typed `JsonObject` and
  `ServiceEndpoint.serviceEndpoint` is typed with `JsonValue` instead of `any`.
  `catch (e: any)` blocks now use `e instanceof Error` narrowing. `updateDID`
  service params are typed `ServiceEndpoint[]`. The CLI gains
  `requirePublicKeyMultibase`/`parseExplicitPaths` helpers, typed
  `resolutionOptions`/`envVMs`, and honors `--update-key` when selecting the
  signing verification method. Ported from upstream PR
  [#119](https://github.com/decentralized-identity/didwebvh-ts/pull/119).
* `updateDID` now rejects `portable: true` in an update entry (portability can
  only be enabled in the first entry) and refuses to move a DID whose
  portability is disabled (`Cannot move DID: portability is disabled`).
  `portable: false` in an update is permitted and permanently locks portability
  off. `verificationMethod` is included in the historical-selector determination
  so a requested-but-absent VM resolves to the last valid document plus an error
  rather than `null`. Ported from upstream PR
  [#129](https://github.com/decentralized-identity/didwebvh-ts/pull/129).

* **Breaking:** `resolveDIDFromLog` now returns `doc: DIDDoc | null`. A
  deactivated DID resolved without an explicit historical selector returns
  `doc: null`, and an explicit selector (`versionNumber` / `versionId` /
  `versionTime` / `verificationMethod`) that matches no entry returns
  `doc: null` with a `NotFound` error rather than falling back to the last valid
  document. Ported from upstream PR
  [#121](https://github.com/decentralized-identity/didwebvh-ts/pull/121).
* resolution enforces strict `versionId` structure (`parseAndValidateVersionId`:
  exactly one `-`, numeric version prefix, non-empty hash, version equal to the
  entry index + 1) and stricter method-parameter rules for entries after the
  first: `scid` must not reappear, `method` must not change away from
  `did:webvh:1.0`, `portable: true` may only be enabled in the first entry, and
  `portable: false` permanently locks portability off. Each entry's `state.id`
  SCID must match the log's SCID. Ported from upstream PR
  [#121](https://github.com/decentralized-identity/didwebvh-ts/pull/121).
* `did:key` verification-method parsing now rejects a fragment that does not
  equal the key multibase. Ported from upstream PR
  [#121](https://github.com/decentralized-identity/didwebvh-ts/pull/121).
* witness-parameter validation now rejects any witness `did:key` whose multikey
  is not Ed25519 (multicodec `0xed01`), per did:webvh v1.0. Ported from upstream
  PR [#120](https://github.com/decentralized-identity/didwebvh-ts/pull/120).

* resolution now enforces `versionTime` on every log entry: it is **required**
  (a log entry missing `versionTime` is rejected), must be **strictly
  increasing** across entries (reordering defense), and must not be more than 5
  minutes in the future (clock-skew tolerance).
* address / host / path-segment parsing is hardened against path-traversal and
  injection: `parseCanonicalAddress` (and therefore `createDID` path handling)
  now rejects `.`/`..` dot-segments, decoded `/`/`\`/NUL within a single path
  segment, leading/trailing whitespace, malformed percent-encoding, and `?`/`#`
  query/fragment components in address, DID-domain, and path contexts. Pre-encoded
  `%3a` port separators are accepted case-insensitively. The fork's
  `http://localhost` affordance for local testing is preserved (upstream enforces
  HTTPS-only).
* `createDID` / `updateDID` validate any caller-supplied `created` / `updated`
  timestamp is not in the future, and `updateDID` / `deactivateDID` now derive a
  strictly monotonic `versionTime` via `createNextVersionTime`.
* `createDate()` now emits full millisecond precision (`toISOString()`) instead
  of truncating to whole seconds, so consecutive entries generated in the same
  second remain strictly increasing.

### Removed

* **Breaking:** the standalone CLI (`src/cli.ts`, the `didwebvh` `bin`, the `cli`
  npm script, and `test/cli-e2e.test.ts`). CLI workflows now live in the separate
  `did-cli-typescript` project, which consumes this library's public API. As a
  result `@stablelib/ed25519` -- previously a runtime dependency only because the
  unbundled CLI imported it -- moved to `devDependencies`, shrinking the published
  package's runtime closure to `@noble/hashes` and `json-canonicalize`.
* **Breaking:** the non-normative `fastResolve` resolution option. The spec
  mandates full verification of every log entry, so resolution always verifies
  every entry's proof; there is no opt-in fast path. Ported from upstream PR
  [#120](https://github.com/decentralized-identity/didwebvh-ts/pull/120).

### Tests

* Backfilled `method.v1.0` coverage: `updateDID` with explicit
  `assertionMethod`/`keyAgreement` options (`happy-path`), resolution of a log
  using the legacy `witnesses`/`witnessThreshold` parameter format
  (`witness`), and error-case coverage in `not-so-happy-path` (missing
  `updateKeys`, missing `address`/`domain`, missing `verificationMethods`,
  out-of-order version number, missing/non-monotonic `versionTime`, mismatched
  `scid` option, matching `requestedDid`, and update/deactivate of an
  already-deactivated DID). `resolve` now asserts a non-existent
  `verificationMethod` resolves to `doc: null` with a `NotFound` error, and
  `watchers` asserts the cleared-watchers (`[]`) shape. Ported from upstream PRs
  [#129](https://github.com/decentralized-identity/didwebvh-ts/pull/129) and
  [#131](https://github.com/decentralized-identity/didwebvh-ts/pull/131).
* Further backfilled `method.v1.0` coverage against upstream's
  `enhance test coverage of method.v1.0` change: `versionTime` clock-skew
  tolerance (accepts up to, rejects beyond, 5 minutes in the future, via a new
  `createFutureDIDLog` test helper), `versionId` structural validation
  (missing/multiple `-` separators, empty hash component), rejection of unknown,
  downgraded, or `scid`-bearing `method`/parameters in later entries, rejection
  of a non-SHA-256 SCID multihash, `requestedDid` mismatch and not-present
  cases, the empty-log "no entries to process" case, and historical
  `versionId`/`versionTime` selectors that stay successful when a later entry is
  corrupted (`not-so-happy-path`); explicit `versionId`/`versionTime` misses
  returning `NotFound` without a latest fallback, explicit empty
  `nextKeyHashes` disabling pre-rotation, and absolute service IDs preventing
  implicit `#files` duplication (`features`); the `did:key` verificationMethod
  fragment-mismatch rejection (`witness`); rejection of a pass-through
  `didDocument` whose substituted id does not match the created DID
  (`did-document-passthrough`); and rejection of DID identifiers containing
  fragment/query contamination or traversal-style path segments (`resolve`).
* Coverage for the `updateDID` behavior changes above (see _Changed_): sparse
  updates preserving prior `alsoKnownAs`/`service` state and omitted
  `updateKeys` staying omitted from update parameters (`happy-path`); omitted
  `nextKeyHashes` inheriting prior pre-rotation state and omitted `updateKeys`
  being rejected while pre-rotation is active (`features`). The existing
  pre-rotation tests were updated for write-time enforcement: `updateKeys MUST
  be in previous nextKeyHashes when updating` now asserts `updateDID` itself
  rejects, `updateKeys MUST be in nextKeyHashes when reading` hand-builds the
  offending entry to still exercise the read-time check, and the now-redundant
  `Require nextKeyHashes to continue if previously set` test was removed.

## 3.2.0 - 2026-06-24

### Added

* export `deriveNextKeyHash` from the package entry, so callers implementing
  key pre-rotation can compute the committed `nextKeyHashes` value
  (`base58btc(multihash_sha2_256(sha256(utf8Bytes(publicKeyMultibase))))`)
  without reaching into internal module paths.

## 3.1.0 - 2026-06-15

### Added

* support `capabilityDelegation` and `capabilityInvocation` as verification
  relationship options on `createDID` / `updateDID` (alongside the existing
  `authentication`, `assertionMethod`, and `keyAgreement` passthroughs), so a
  single verification method can be referenced by id across all five
  relationships -- matching the `did:web` shape -- instead of being limited to
  the one relationship implied by its `purpose`.
* a verification method's `purpose` may now be an **array** of relationships
  (`DataIntegrityProofPurpose[]`), not just a single value. A key declared with
  `purpose: ['authentication', 'assertionMethod', 'capabilityDelegation',
  'capabilityInvocation']` is added once to `verificationMethod` and referenced
  by id from each listed relationship -- the ergonomic way to produce the
  `did:web` shape without building relationship-id strings by hand. A single
  string still works; absent (or empty) still defaults to `authentication`.
* export `DID_PLACEHOLDER` (the `{DID}` substitution token) and `createVMID`
  from the package entry, so callers can construct verification-method id
  references (e.g. `` `${DID_PLACEHOLDER}#${publicKeyMultibase.slice(-8)}` ``)
  without depending on internal magic strings.

### Changed

* `normalizeVMs` no longer copies the creation-time `purpose` directive onto the
  emitted `verificationMethod` entries; `purpose` is not a DID Core
  verification-method property and previously leaked into the published DID
  document. The relationship arrays (`authentication`, etc.) are unaffected.

## 3.0.0-3.0.2 - 2026-06-14

### Package

* rename the package from `didwebvh-ts` to `@interop/did-method-webvh` and move
  the repository to `interop-alliance/did-method-webvh`; update import specifiers
  and docs accordingly (the `didwebvh` CLI bin name is unchanged)

### BREAKING CHANGES

* remove the legacy `did:webvh:0.5` spec implementation (`src/method_versions/method.v0.5.ts`); the library now supports `did:webvh:1.0` only:
  * resolving a DID log whose first entry declares `method: 'did:webvh:0.5'` (including via `updateDID`/`deactivateDID`, which resolve the log internally) throws `'did:webvh:0.5' is not a supported method version.`
  * `createDID` throws the same error if passed an explicit non-1.0 `method` option (previously an untyped option that selected the v0.5 implementation)
* remove "controlled-mode" local file resolution from the library; it now lives in `examples/express-resolver.ts`:
  * `resolveDID` no longer consults the `DID_VERIFICATION_METHODS` env var or reads DID logs from the local `./src/routes/` directory; it always resolves over HTTPS
  * `resolveDID` no longer returns a `controlled` field in its result (success or error)
  * `fetchLogFromIdentifier` loses its second (`controlled`) parameter
  * the internal `getActiveDIDs` helper is removed (it was not exported from the package entry point)
  * the `src/routes/` fixture data moves to `examples/routes/`
  * servers that control their own DID logs should read the log file themselves and call the existing `resolveDIDFromLog` export (see `resolveDIDLocalFirst` in `examples/express-resolver.ts` for a reference implementation)

### Build System

* replace the esbuild multi-bundle build (ESM/CJS/browser/CLI) with a plain `tsc` build emitting a single ESM target plus declarations to `dist/`; the `require` entry point is dropped (Node >= 20.19 can `require()` ESM natively)
* remove unused dependencies (`cookie`, `glob`, `js-yaml`) and unused dev dependencies (`esbuild`, `@sinclair/typebox`, `@types/express`)
* move `@stablelib/ed25519` to `dependencies` (the unbundled CLI imports it at runtime)
* the CLI now ships as `dist/cli.js` (was `dist/cli/didwebvh.js`); the `didwebvh` bin name is unchanged
* upgrade `vitest` from v3 to v4 (no test or config changes required)

### Tests

* add test coverage measurement: `@vitest/coverage-v8` dev dependency and a `test:coverage` script (informational only, no thresholds; the CLI is exercised via subprocesses, which V8 coverage cannot see)
* add tests for the HTTPS resolution path (`resolveDID`, `fetchLogFromIdentifier`, `fetchWitnessProofs`) using a stubbed global `fetch`, covering success, 404/notFound mapping, empty and invalid logs, SCID mismatch, and network failure
* add unit tests for multibase/multihash decode error branches, the buffer utilities (both Node and browser paths), and the hash helpers

## [2.7.4](https://github.com/decentralized-identity/didwebvh-ts/compare/v2.7.3...v2.7.4) (2026-04-24)


### Bug Fixes

* default verification method controller to the DID ([f3ac134](https://github.com/decentralized-identity/didwebvh-ts/commit/f3ac134278871bf059c60f0be2c7da5889264a3c))

## [2.7.3](https://github.com/decentralized-identity/didwebvh-ts/compare/v2.7.2...v2.7.3) (2026-04-18)


### Bug Fixes

* entry hash bug ([cf948fe](https://github.com/decentralized-identity/didwebvh-ts/commit/cf948fe8d8401b69a1ab0b0a974d80aa64bb0af6))

## [2.7.2](https://github.com/decentralized-identity/didwebvh-ts/compare/v2.7.1...v2.7.2) (2026-03-03)


### Bug Fixes

* resolver integrity and validation hardening ([a4b6b27](https://github.com/decentralized-identity/didwebvh-ts/commit/a4b6b277862258cafb7be17c0a7810c3123e792c))

## [2.7.1](https://github.com/decentralized-identity/didwebvh-ts/compare/v2.7.0...v2.7.1) (2026-01-24)


### Bug Fixes

* remove npm token ([c9fb8a3](https://github.com/decentralized-identity/didwebvh-ts/commit/c9fb8a3280466f31ccb31a66cd25562a823dd7ad))
* update node version in action ([49e07b0](https://github.com/decentralized-identity/didwebvh-ts/commit/49e07b01a4b87047900d2ab30aff7189660ee506))
* updated semantic release ([1802ea5](https://github.com/decentralized-identity/didwebvh-ts/commit/1802ea526f75f7c08b0b2fc861a2743cf0080b4c))

# [2.7.0](https://github.com/decentralized-identity/didwebvh-ts/compare/v2.6.0...v2.7.0) (2026-01-24)


### Features

* add id token perm to publish action ([07d801d](https://github.com/decentralized-identity/didwebvh-ts/commit/07d801deceae05b88e236e1bdd9f333cce98c86d))

# [2.6.0](https://github.com/decentralized-identity/didwebvh-ts/compare/v2.5.7...v2.6.0) (2026-01-24)


### Features

* bump version ([e1c4a29](https://github.com/decentralized-identity/didwebvh-ts/commit/e1c4a29a4b4fe6fc6530f3f4987f0cab92079396))

## [2.5.7](https://github.com/decentralized-identity/didwebvh-ts/compare/v2.5.6...v2.5.7) (2026-01-23)


### Bug Fixes

* updated dependencies for security vulnerabilities ([2c0ac78](https://github.com/decentralized-identity/didwebvh-ts/commit/2c0ac787e75a29382788f903286bdc0fc7f13fb1))

## [2.5.6](https://github.com/decentralized-identity/didwebvh-ts/compare/v2.5.5...v2.5.6) (2025-11-12)


### Bug Fixes

* correct host normalization in toASCII for numeric domains like 2060.io ([b226c69](https://github.com/decentralized-identity/didwebvh-ts/commit/b226c69da1d77391b4f4c7d51144f47bab64f326))

## [2.5.5](https://github.com/decentralized-identity/didwebvh-ts/compare/v2.5.4...v2.5.5) (2025-10-08)


### Bug Fixes

* allow verification methods without publicKeyMultibase ([ebe9822](https://github.com/decentralized-identity/didwebvh-ts/commit/ebe9822c0dd40dc8fbd7b56213c7a4734f75658c))

## [2.5.4](https://github.com/decentralized-identity/didwebvh-ts/compare/v2.5.3...v2.5.4) (2025-09-02)


### Bug Fixes

* remove extra comma ([70ee446](https://github.com/decentralized-identity/didwebvh-ts/commit/70ee446c9192128eabd084c8b278783e7363a7fd))
* update DID without recalculating verification methods ([15c47e7](https://github.com/decentralized-identity/didwebvh-ts/commit/15c47e7e6050a895eab7ee4abc55fe45baa94de3))

## [2.5.3](https://github.com/decentralized-identity/didwebvh-ts/compare/v2.5.2...v2.5.3) (2025-08-15)


### Bug Fixes

* remove base externals from build configurations ([18a7a23](https://github.com/decentralized-identity/didwebvh-ts/commit/18a7a2339895155e6fa10c9a9dab23fccf29a203))

## [2.5.2](https://github.com/decentralized-identity/didwebvh-ts/compare/v2.5.1...v2.5.2) (2025-08-14)


### Bug Fixes

* enhance environment detection and dynamic fs import handling ([474fd2c](https://github.com/decentralized-identity/didwebvh-ts/commit/474fd2ccac84ef2c5ce6755d244dbbf10472c9ac))

## [2.5.1](https://github.com/decentralized-identity/didwebvh-ts/compare/v2.5.0...v2.5.1) (2025-08-14)


### Bug Fixes

* update React Native entry points in package.json ([95ad5d8](https://github.com/decentralized-identity/didwebvh-ts/commit/95ad5d88f2796b28bf45048452b4ddeaec586e16))

# [2.5.0](https://github.com/decentralized-identity/didwebvh-ts/compare/v2.4.1...v2.5.0) (2025-08-14)


### Features

* add support for React Native in package.json ([2f16d19](https://github.com/decentralized-identity/didwebvh-ts/commit/2f16d19e5d03a8afe538dabe1ca50d0a87f7e5dc))

## [2.4.1](https://github.com/decentralized-identity/didwebvh-ts/compare/v2.4.0...v2.4.1) (2025-07-23)


### Bug Fixes

* enhance verification method handling and improve CLI tests ([275152e](https://github.com/decentralized-identity/didwebvh-ts/commit/275152e1d545051dfef673474c3ec4505ba47f94))

# [2.4.0](https://github.com/decentralized-identity/didwebvh-ts/compare/v2.3.2...v2.4.0) (2025-07-16)


### Bug Fixes

* update witness parameter handling and types ([c783641](https://github.com/decentralized-identity/didwebvh-ts/commit/c783641ad318565923fcfcd896ab44370c39363f))


### Features

* enhance cryptographic interface and implementation ([a37c99b](https://github.com/decentralized-identity/didwebvh-ts/commit/a37c99b7bf1d53ba607f1038c21c3265ff05f091))
* enhance witness handling and resolution logic ([cb453a8](https://github.com/decentralized-identity/didwebvh-ts/commit/cb453a852cfcab2b474bf1c650f41362bd31f2b2))
* implement witness proof generation and enhance CLI functionality ([84bbc4f](https://github.com/decentralized-identity/didwebvh-ts/commit/84bbc4f79140c102af54a0a7d91ff1a7725ed048))

## [2.3.2](https://github.com/decentralized-identity/didwebvh-ts/compare/v2.3.1...v2.3.2) (2025-06-24)


### Bug Fixes

* improve dynamic filesystem module loading ([817897e](https://github.com/decentralized-identity/didwebvh-ts/commit/817897e2fea7183ab46bda2d16b69325f9f0ff79))

## [2.3.1](https://github.com/decentralized-identity/didwebvh-ts/compare/v2.3.0...v2.3.1) (2025-06-24)


### Bug Fixes

* update log handling to use async/await ([31067af](https://github.com/decentralized-identity/didwebvh-ts/commit/31067af464b802463859352a49291c02ac111857))

# [2.3.0](https://github.com/decentralized-identity/didwebvh-ts/compare/v2.2.0...v2.3.0) (2025-06-23)


### Bug Fixes

* improve filesystem access handling in utils ([ec72a75](https://github.com/decentralized-identity/didwebvh-ts/commit/ec72a75b0efa757fe5e76ce1d7f522ed56377c6b))


### Features

* add paths support in DID creation and testing ([ee51df5](https://github.com/decentralized-identity/didwebvh-ts/commit/ee51df52059a06d583eece78bc8aad9e9abc9802))

# [2.2.0](https://github.com/decentralized-identity/didwebvh-ts/compare/v2.1.0...v2.2.0) (2025-06-18)


### Bug Fixes

* improve test script logging and cleanup ([4df9663](https://github.com/decentralized-identity/didwebvh-ts/commit/4df9663d7a702c9a586cb1dbebb380e39ca85707))


### Features

* add watcher support to DID creation and updates ([8d206bd](https://github.com/decentralized-identity/didwebvh-ts/commit/8d206bdf1452d435f2c370e1753c22799f5dc8ec))
* enhance DID resolution error handling and add ProblemDetails interface ([b331c46](https://github.com/decentralized-identity/didwebvh-ts/commit/b331c4630d35005d66bea80bb2904c5bfe1ee415))
* enhance error handling and status code mapping in DID resolution ([849d0c6](https://github.com/decentralized-identity/didwebvh-ts/commit/849d0c60ef04efb17c66e155bc3072273a166ac2))
* enhance internationalized domain handling in utils ([f19f831](https://github.com/decentralized-identity/didwebvh-ts/commit/f19f831e4463071e06c50b6966ae4a6769fc0ce3))
* enhance test logging functionality in DID operations ([8d66bcc](https://github.com/decentralized-identity/didwebvh-ts/commit/8d66bcce45a287f1e953bcff662d92c99615d10c))
* implement domain encoding in DID creation ([4369f70](https://github.com/decentralized-identity/didwebvh-ts/commit/4369f706a83134b9b1cfabcc5e6f802262863e26))
* improve filesystem access and domain handling in utils ([f6a6154](https://github.com/decentralized-identity/didwebvh-ts/commit/f6a61548543f130a02e89008c880ceba307f28b6))
* update examples and scripts for improved clarity and functionality ([4ff2465](https://github.com/decentralized-identity/didwebvh-ts/commit/4ff24652887d1c8c03f12af6ab4814051835b7f5))

# [2.1.0](https://github.com/decentralized-identity/didwebvh-ts/compare/v2.0.2...v2.1.0) (2025-05-23)


### Features

* add @noble/hashes dependency and refactor createHash function to use it ([4527738](https://github.com/decentralized-identity/didwebvh-ts/commit/45277380d9ea9bafd6d581e9fb123002f6be3795))

## [2.0.2](https://github.com/decentralized-identity/didwebvh-ts/compare/v2.0.1...v2.0.2) (2025-05-23)


### Bug Fixes

* update getFileUrl to use domain end index for URL construction ([b4aa3af](https://github.com/decentralized-identity/didwebvh-ts/commit/b4aa3af9e96a5ebae0a20fafab711f6ff261809f))

## [2.0.1](https://github.com/decentralized-identity/didwebvh-ts/compare/v2.0.0...v2.0.1) (2025-04-25)


### Bug Fixes

* export resolveDIDFromLog ([eace3c8](https://github.com/decentralized-identity/didwebvh-ts/commit/eace3c82e2a72fe3e38e2ae7aa69b6e47f113d70))

# [2.0.0](https://github.com/decentralized-identity/didwebvh-ts/compare/v1.1.0...v2.0.0) (2025-03-24)


### chore

* Bump version ([377f423](https://github.com/decentralized-identity/didwebvh-ts/commit/377f4237ab5b79119d410d54f33b89b0307e007b))


### BREAKING CHANGES

* see previous

# [1.1.0](https://github.com/decentralized-identity/didwebvh-ts/compare/v1.0.3...v1.1.0) (2025-03-24)


### Bug Fixes

* check SCID in DID matches log ([2590811](https://github.com/decentralized-identity/didwebvh-ts/commit/259081152b25960dd54ce3201a60e1fc7d7822db))
* remove multiformats dep ([974224b](https://github.com/decentralized-identity/didwebvh-ts/commit/974224b5b1df23701f049b9926e73af66a28e9ba))
* remove server ([2689012](https://github.com/decentralized-identity/didwebvh-ts/commit/2689012f81a547a8ac205ab9310af88ccf6d13ba))


### Features

* add Elysia and Express resolver examples with Ed25519 verification ([ea0b5fa](https://github.com/decentralized-identity/didwebvh-ts/commit/ea0b5fa6c8bf4b447e29e0554063f07d762e7ad5))

# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [2.0.0] - 2024-03-24

### Added
- New `Signer` interface for implementing custom signing logic
- New `AbstractCrypto` class for easier signer implementation
- New `SigningInput` and `SigningOutput` interfaces
- New `SignerOptions` interface for configuring signers
- New `createDocumentSigner` function for creating document signers
- New example implementations in `src/examples`
  - `elysia-signer.ts`: Example using `AbstractCrypto`
  - `express-signer.ts`: Example implementing `Verifier` directly for HSM/KMS integration

### Changed
- Removed built-in cryptographic implementations
- Made cryptographic functionality injectable through the `Signer` interface
- Improved documentation and examples

### Deprecated
- `createSigner` function - use `createDocumentSigner` with your own `Signer` implementation instead
- `generateEd25519VerificationMethod` - implement your own key generation logic
- `generateX25519VerificationMethod` - implement your own key generation logic

### Removed
- `@noble/ed25519` dependency
- `@noble/curves` dependency
- Built-in Ed25519 signing implementation
- Built-in key generation logic

### Security
- Users now have full control over cryptographic implementations
- Better support for HSM and KMS integrations
- Improved key management flexibility


## [1.0.3](https://github.com/decentralized-identity/didwebvh-ts/compare/v1.0.2...v1.0.3) (2025-02-10)


### Bug Fixes

* remove build crypto inject ([2d8c184](https://github.com/decentralized-identity/didwebvh-ts/commit/2d8c1846978131a56ff42eae45950c8163357374))

## [1.0.2](https://github.com/decentralized-identity/didwebvh-ts/compare/v1.0.1...v1.0.2) (2025-01-27)


### Bug Fixes

* bump version ([8194920](https://github.com/decentralized-identity/didwebvh-ts/commit/8194920f290a46857c8bb82a720b46fe6211baf1))

# 1.0.0 (2025-01-27)


### Bug Fixes

* add github app to publish workflow ([59fc55a](https://github.com/decentralized-identity/didwebvh-ts/commit/59fc55a2568067d7eba952d9ac51adc29f7299db))
* Fix release workflow ([2b429b4](https://github.com/decentralized-identity/didwebvh-ts/commit/2b429b4dcd52d1ebe9c9744a5903272ed4c406bb))
* include dist folder recursively in publish ([f7b1cd5](https://github.com/decentralized-identity/didwebvh-ts/commit/f7b1cd514aa99b25f7bd2466283f95afa55ab9d1))
* **package:** fix name ([e33ce21](https://github.com/decentralized-identity/didwebvh-ts/commit/e33ce2146615bc2fd2d300a425176e83acf334cd))
* proper branch name for publish action ([ce39b9b](https://github.com/decentralized-identity/didwebvh-ts/commit/ce39b9b3b26ec49269f261a9a9fb8305d95872c8))
* proper semantic release branch config ([343eec7](https://github.com/decentralized-identity/didwebvh-ts/commit/343eec76575deab7d579e6e8844128627ea70660))
* release branch instead of main ([42db471](https://github.com/decentralized-identity/didwebvh-ts/commit/42db471500e4317b8442b808ae0cf3162599f040))
* release config for semantic-release tool ([3f59d12](https://github.com/decentralized-identity/didwebvh-ts/commit/3f59d12ec1130967c345d27549506e4625a9d386))
* releaserc.js file to module ([e750e7a](https://github.com/decentralized-identity/didwebvh-ts/commit/e750e7a3391c3e1e2fdb024b96bb1f56ff16bd0b))
* trigger release ([2b4c1db](https://github.com/decentralized-identity/didwebvh-ts/commit/2b4c1db7e10c558b56a9e70eea8290c72d5d1c0e))
* try forcing last release ([5b3360c](https://github.com/decentralized-identity/didwebvh-ts/commit/5b3360c5eedc1cf2abed5070cf0635a428b4ebed))


### Features

* add npm release ([8903f8d](https://github.com/decentralized-identity/didwebvh-ts/commit/8903f8d4edebc1cc7fe9c04e4c2b8d9ade12c1a3))
* minor version bump ([0751250](https://github.com/decentralized-identity/didwebvh-ts/commit/0751250d006cc9c085d78ba66091f05d576f02f8))

# @interop/did-method-webvh Changelog

## 0.1.0 - 2025-01-10

### Updated
- Rename `tdw` to `webvh`.

## 0.0.2 - 2024-04-04

### Added
- Add `options` to resolveDID.
  - Option `versionId` to query specific version.
  - Option `versionTime` to query specific time.

## 0.0.1 - 2024-04-02

### Added
- Add initial files.
