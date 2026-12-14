# Agent Guidelines

This file provides guidance to coding agents when working with
code in this repository.

## Overview

This is a TypeScript library implementing the `did:webvh` specification ([v1.0])
for Decentralized Identifiers (DIDs). It also implements `did:webvh:1.1`
(ML-DSA proofs) from the open spec PR decentralized-identity/didwebvh#324. It
provides create, resolve, update, and deactivate operations, plus example
resolver servers. It also implements
`did:vh` (DIF Editors Draft v0.1) over the same log code, exported from the
`/vh` subpath. `did:vh:1.0` has the rules of `did:webvh:1.1`, ahead of the
draft, which names only `eddsa-jcs-2022`.

[v1.0]: https://identity.foundation/didwebvh/v1.0/

## Provenance

Originally forked from
[decentralized-identity/didwebvh-ts](https://github.com/decentralized-identity/didwebvh-ts).

- **Upstream remote:** `up` ->
  `git@github.com:decentralized-identity/didwebvh-ts.git`. Run `git fetch up`
  first; the comparison ref below is `up/main`. (`origin` is the fork,
  `interop-alliance/did-method-webvh`.)
- **Fork point:** `371891f` (upstream PR #115, "fix/linting").

## Commands

```bash
# Run all tests
npm test

# Run a single test file
npx vitest run test/happy-path.test.ts

# Run tests in watch mode, stopping on first failure
npm run test:bail

# Build distribution artifacts
npm run build

# Clean the build output
npm run build:clean

# Type check
npm run check

# Lint (Biome)
npm run lint
```

## Architecture

### Entry Points

- **[src/method.ts](src/method.ts)** -- Public API wrapper. Exports `createDID`,
  `resolveDID`, `resolveDIDFromLog`, `updateDID`, `deactivateDID`. Delegates to
  the spec implementation and adds log fetching, error metadata, and test-log
  capture.
- **[src/index.ts](src/index.ts)** -- Barrel re-export of `method.ts` and the
  supporting modules.

- **[src/vh.ts](src/vh.ts)** -- The did:vh public API (the `/vh` subpath
  export): `createDID`, `updateDID`, `deactivateDID`, `resolveDID`,
  `resolveDIDFromLog`, `dereference`. It runs the shared log code under
  `VH_PROFILE`. `resolveDID` takes the log from `didLog` or `srcLog` and
  derives nothing from the DID. The did:webvh index does not re-export it.

### Spec Implementation

- **[src/method_versions/profile.ts](src/method_versions/profile.ts)** --
  `MethodProfile`, with `WEBVH_PROFILE` and `VH_PROFILE`. The three modules
  below take the `method` parameter values, the `state.id` parser and the
  rule differences from a profile, and default to did:webvh. A profile's
  `versions` lists the `MethodVersion`s it accepts, lowest first, each with
  its permitted cryptosuites (`did:webvh:1.0`: `eddsa-jcs-2022`;
  `did:webvh:1.1` and `did:vh:1.0`: also the three ML-DSA suites).

- **[src/method_versions/method.v1.0.ts](src/method_versions/method.v1.0.ts)** --
  Spec (v1.0) entry points for `createDID`, `updateDID`, `deactivateDID`, and
  `resolveDIDFromLog`; merges entry parameters into resolution metadata.
- **[src/method_versions/method.v1.0.entries.ts](src/method_versions/method.v1.0.entries.ts)** --
  Log entry construction: `prepareGenesisEntry`, `prepareUpdateEntry`,
  `prepareDeactivationEntry`, and entry finalization (hashing + signing).
- **[src/method_versions/method.v1.0.resolution.ts](src/method_versions/method.v1.0.resolution.ts)** --
  Log resolution: entry validation, hash-chain and pre-rotation checks,
  witness threshold enforcement, version selection. It tracks the method
  version in effect (an entry that raises it is processed under the new
  one) and whether an earlier entry had a post-quantum proof. Logs
  declaring a `method` value the profile does not list are rejected.

### Key Supporting Modules

- **[src/cryptography.ts](src/cryptography.ts)** -- `AbstractCrypto` base class
  for implementors to extend; `createDataIntegrityProofTemplate` and
  `signDataIntegrityProof` for proof construction; `createSigningInput`, the
  signing input by cryptosuite (`prepareDataForSigning` for eddsa-jcs-2022).
  Consumers implement `sign()` and `verify()`.
- **[src/cryptosuites.ts](src/cryptosuites.ts)** -- The cryptosuite table
  (suite, multikey codec, key algorithm, post-quantum flag, `proofValue`
  encoding) and the key and `proofValue` checks built on it. The ML-DSA
  signing input comes from `@interop/mldsa-signature`; nothing here derives
  hashes itself.
- **[src/verifier.ts](src/verifier.ts)** -- `defaultWebvhLogVerifier`:
  Ed25519 over `@noble/curves`, ML-DSA over `@interop/mldsa-multikey`,
  chosen by the `algorithm` argument the resolver passes.
- **[src/witness.ts](src/witness.ts)** -- Witness proof primitives and
  validation: `countVerifiedWitnessApprovals`, `validateWitnessParameter`,
  `resolveWitnessParameter`, `createWitnessProof`, `fetchWitnessProofs`.
- **[src/witness-signing.ts](src/witness-signing.ts)** -- The witness-side
  `signWitnessProofEntry`, which validates a candidate log through the
  resolver's `resolveWitnessCandidateRequirement` before signing. It lives
  above `witness.ts` because the resolver imports the primitives.
  Witness thresholds are enforced inside resolution; there is no separate
  public witness-introspection API (upstream's `getWitnessRequirements` /
  `verifyWitnessProofs` / `resolveLogWithWitnessResults` were not adopted;
  the candidate-requirement helper covers the one internal use).
- **[src/path-handler.ts](src/path-handler.ts)** -- DID URL path handling:
  `parseDidUrl` (the one DID URL parser; `parseVerificationMethodUrl` in
  `dereference.ts` is built on it), `selectPathHandler` (longest-match
  `PathHandler` selection over the document's own services; the implicit
  `#files` / `#whois` services are not applied), and `pathHandlerUrl`. Every
  `PathHandler` service is handled by appending the rest of the path to its
  `serviceEndpoint`; the specification's `PathService` type is not required.
  Pure; `dereference` in `method.ts` composes it with `resolveDID`.
- **[src/did-document.ts](src/did-document.ts)** -- DID document construction
  and queries: `createDIDDoc`, `findVerificationMethod`,
  `generateParallelDidWeb`, placeholder replacement.
- **[src/utils.ts](src/utils.ts)** -- Identifier parsing (
  `parseDidWebvhIdentifier`, `parseDidWebvh`, `parseCanonicalAddress`), resolution URL
  derivation (`getBaseUrl`, `getFileUrl`), log I/O, and fetching. `loadDIDLog`
  and `loadWitnessProofs` are the two places the library reaches the network;
  with the `network: 'none'` option set, neither makes a request. Both
  fetches go through `fetchBounded` in
  [src/utils/bounded-fetch.ts](src/utils/bounded-fetch.ts) (deadline, body
  size limit, redirects refused, 404 returned as `undefined` and any other
  non-ok status thrown). Retrieval failures are thrown as
  `DIDResolutionError` with a `notFound` or `internalError` code, and
  `mapErrorToCode` reads that code and does not inspect messages.
- **[src/vh-driver.ts](src/vh-driver.ts)** -- The did:vh did-io driver (the
  `/vh/driver` subpath export), `createDidVhDriver`. It takes the log (and
  witness proofs) from the caller's `loadLog` callback, and from the `src`
  DID URL parameter when the callback has none.
  **[src/vh-did-url.ts](src/vh-did-url.ts)** holds `parseVhDidUrl` and
  `applyVhDidUrl`, the DID URL handling it shares with `dereference`.
  **[src/driver-shared.ts](src/driver-shared.ts)** holds the helpers shared with the
  did:webvh driver: `requireResolvedDocument`,
  `requireFragmentNode` and `narrowDriverOptions`.
- **[src/vh-source.ts](src/vh-source.ts)** -- did:vh log sources:
  `parseSourceReference` validates a `srcLog` / `srcWitness` URL (`https`;
  loopback `http` and `file:` only for a resolver marked `local`),
  `retrieveSource` retrieves it through `fetchBounded` or the filesystem
  (and is where a reference in any other scheme is refused), and
  `deriveSrcReferences` derives both from the `src` DID URL parameter.
  **[src/utils/did-vh-identifier.ts](src/utils/did-vh-identifier.ts)** holds
  `parseDidVhIdentifier`.
- **[src/interfaces.ts](src/interfaces.ts)** -- All TypeScript interfaces (
  `Signer`, `Verifier`, `DIDDoc`, `DIDLog`, `DIDLogEntry`, etc.).
- **[src/constants.ts](src/constants.ts)** -- `METHOD` constant, `PLACEHOLDER`
  used during DID creation, and `VERIFICATION_RELATIONSHIPS`.
- **[src/utils/crypto.ts](src/utils/crypto.ts)**, *
  *[src/utils/buffer.ts](src/utils/buffer.ts)**, *
  *[src/utils/multiformats.ts](src/utils/multiformats.ts)**, *
  *[src/utils/iso8601-datetime.ts](src/utils/iso8601-datetime.ts)** --
  Low-level hashing (`deriveHash`, `deriveNextKeyHash`), buffer conversion,
  multibase encoding, and versionTime parsing/validation.

### Typical Call Flow

```
createDID(options) [method.ts]
  to method.v1.0.createDID() [method_versions/method.v1.0.ts]
      to prepareGenesisEntry() [method_versions/method.v1.0.entries.ts]
          to createDIDDoc() [did-document.ts]
          to createDataIntegrityProofTemplate() + signDataIntegrityProof()
             [cryptography.ts]
      to returns { did, doc, log }
```

### Build Output

The library builds with plain `tsc` to a single ESM target with TypeScript
declarations in `dist/`. The same files serve Node, browsers (via the consumer's
bundler), and React Native.

### Test Utilities

**[test/utils.ts](test/utils.ts)** provides `TestCryptoImplementation` (Ed25519
mock), `createTestSigner()`, `createTestVerifier()`,
`generateTestVerificationMethod()`, and `nextSecond()` for use across all test
files. Tests use Vitest.

**[test/vectors/](test/vectors/)** holds committed logs (`did.jsonl`,
`did-witness.json`) with the document and metadata each must resolve to
(`expected.json`), checked by `test/vectors.test.ts`. ML-DSA signing is
hedged and the keys are not kept, so a vector cannot be edited by hand.
Regenerate all of them with `npx tsx test/vectors/generate.ts`; the tests
do not run it. `.gitignore` excludes `*.jsonl` except these logs.

### Examples

**[examples/](examples/)** contains reference implementations:
`express-resolver.ts` shows how to serve DID resolution over HTTP; `signer.ts`
shows how to extend `AbstractCrypto`. The examples are their own private npm
package consuming `@interop/did-method-webvh` via a `file:..` dependency, so they import the *
*built** `dist/` output -- rebuild the library before exercising them.

## Code Style

### Functions

- Prefer named `async function` declarations over arrow functions at module
  level
- Export functions and classes inline (`export async function ...`,
  `export class ...`)

## Fork Maintenance: Porting Upstream PRs

This repository is maintained as a fork
of [decentralized-identity/didwebvh-ts](https://github.com/decentralized-identity/didwebvh-ts).
When porting an upstream PR, translate it through the following deliberate
divergences (newest first). Library behavior and public API are otherwise kept
aligned with upstream.

### did:webvh 1.1 (ML-DSA proofs) is implemented ahead of upstream

This fork implements `did:webvh:1.1` from the open spec PR
decentralized-identity/didwebvh#324. As of 2026-12-14 that PR is not merged
and upstream has no 1.1 or ML-DSA work. Version 1.1 permits the
`mldsa44-jcs-2024`, `mldsa65-jcs-2024` and `mldsa87-jcs-2024` cryptosuites
beside
`eddsa-jcs-2022`, requires a proof's suite to match its key type, forbids a
key signing two proofs of one entry, and requires a post-quantum proof on
every entry after the first one that has one. `createDID` still writes
`did:webvh:1.0` by default. `Verifier.verify` takes an optional fourth
`algorithm` argument.

`did:vh:1.0` carries these same rules from its first version. did:vh version
1 is still unfinished (Editors Draft), and it is assumed to start from where
the latest did:webvh version leaves off. So this fork gives `did:vh:1.0` the
did:webvh 1.1 rules instead of minting a second did:vh version. The Editors
Draft v0.1 text names only `eddsa-jcs-2022`, so this is ahead of the draft.
There is no `did:vh:1.1` and no method version upgrade step for did:vh. An
Ed25519 did:vh DID moves to ML-DSA by an ordinary update that puts an ML-DSA
key in `updateKeys`. A log declaring a newer did:vh version is
`featureNotSupported`.

The suite table is `src/cryptosuites.ts`. The method versions and their
permitted suites are `versions` in `src/method_versions/profile.ts`. The
ML-DSA signing input comes from `@interop/mldsa-signature` and ML-DSA
verification from `@interop/mldsa-multikey`.

ML-DSA proofs name `did:key:<multikey>#vm`. That form follows
w3c-ccg/did-key-spec#78 and is ahead of the #324 text, which pins the long
`did:key:<multikey>#<multikey>` form. Ed25519 proofs keep the long form.
`parseDidKeyVerificationMethod` in `src/utils/did-key.ts` is the one reader.
It accepts `#<multikey>` for any key, and `#vm` only for a base64url (`u`)
multikey. A fragmentless `did:key` and any other fragment are rejected,
under every method version and for did:vh. The key always comes from the
DID, so both forms are one key for the one-key-one-proof rule and for
witness counting. `didKeyVerificationMethodId` in the same file is the one
writer. `decodeProofValue` in `src/cryptosuites.ts` accepts base58btc or base64url
for every suite, under every method version; the suite table's
`proofValueEncoding` is the encoding the writers use.

**When porting:** an upstream change that hard-codes `eddsa-jcs-2022`,
`decodeEd25519Multikey` or an Ed25519-only witness or update key check
lands on the table and the `MethodVersion` in effect, so it keeps applying
per method version. Upstream tests or fixtures that use a fragmentless
`did:key` verification method needs the long form here. If the spec PR changes before it
merges, follow the merged text. If did-key-spec#78 or #324 settles on a
different ML-DSA fragment, change `didKeyVerificationMethodId` and the
reader together. If upstream adds 1.1 support of its own, reconcile with it then.
did:vh 1.0 uses the did:webvh 1.1 rule set and follows it when that changes.

### Lazy loading of the default verifier was declined

Upstream (`0981464`, `0fd53b8`) imports `@noble/curves` inside
`defaultVerifier.verify` through a `src/utils/ed25519.ts` shim. A failed
import throws a new `VerifierLoadError`, which the resolvers report as
`internalError` and two catch blocks rethrow.

This fork declined it. `defaultWebvhLogVerifier` in `src/verifier.ts` keeps
its static imports (`@noble/curves`, and `@interop/mldsa-multikey` for
ML-DSA), and there is no `VerifierLoadError`. The saving only
reaches a consumer that always passes its own `verifier`, and the known
consumers use the default. The cost would be a chunk-load failure mode on
every verification path.

**When porting:** upstream changes to the dynamic import, the
`src/utils/ed25519.ts` shim, `VerifierLoadError`, or its rethrows are N/A.
Other changes to `defaultVerifier` land on `defaultWebvhLogVerifier`. Future
sweeps should not re-raise them.

### `didWebvhToHttps` and `parseDidWebvhUrl` were declined

Upstream PR #224 (`3931ce6`, `d5c51ec`) added three public functions in
`src/parser.ts`. This fork ported only `parseDidWebvh` and its `DidWebvh`
result type, into `src/utils/did-identifier.ts`. Unlike upstream's, it
accepts a `localhost` host.

- `didWebvhToHttps` was declined. The fork's equivalent is `getBaseUrl`,
  which stays exported (upstream stopped exporting it). The fork's function
  returns an `http` URL for `localhost`, so upstream's name would be
  inaccurate here.
- `parseDidWebvhUrl` was declined. Upstream builds it on `did-resolver`'s
  `parse`, which this fork does not depend on, and `parseDidUrl` in
  `path-handler.ts` is the fork's one DID URL parser.

**When porting:** upstream changes to `didWebvhToHttps` land on `getBaseUrl`
/ `buildBaseUrl`. Changes to `parseDidWebvh` or `toPublicDidWebvh` land on
`parseDidWebvh` in `src/utils/did-identifier.ts`. Changes that only touch
`parseDidWebvhUrl` are N/A. Upstream's `buildWitnessUrl` is
`getWitnessFileUrl` here. Future sweeps should not re-raise the two declined
names.

### The log code takes a method profile (did:vh)

Upstream's log code is did:webvh-only: it imports the `method` constant and
the identifier parser directly. This fork also implements did:vh, so
`method.v1.0.ts`, `method.v1.0.entries.ts` and `method.v1.0.resolution.ts`
read those from a `MethodProfile` (`src/method_versions/profile.ts`). The
profile supplies the `method` parameter values and their permitted
cryptosuites, the `state.id` parser, whether the DID names a location, and
the rule flags that differ between the two methods. `WEBVH_PROFILE` is the default everywhere and reproduces
this fork's did:webvh behavior. `VH_PROFILE` is passed only by `src/vh.ts`. As of
2026-11-07 upstream has no did:vh work.

`VH_PROFILE` lists the one version `did:vh:1.0`. It permits all four
cryptosuites and sets `uniqueProofKeys`, as `did:webvh:1.1` does.

Answering from the last valid entry is not a profile rule. It is the
`returnLastValidEntry` resolution option, which only the did:vh `resolveDID`
sets (through `traverseV1Log`, which also returns the valid entry count).
did:vh `updateDID`, `deactivateDID` and `resolveDIDFromLog` leave it unset
and throw on an invalid entry, as did:webvh does.

**When porting:** an upstream change to those three files that reads
`METHOD_PROTOCOL_V1_0` or calls `parseDidWebvhIdentifier` lands on
`profile.method` / `profile.parseStateId`. A new did:webvh rule that did:vh
does not share (or the reverse) becomes a profile flag; a rule both share
needs no flag. Portability, moves and the parallel `did:web` alias stay
behind `profile.hasLocation`. `did-document.ts` (`convertWebvhIdToWebId`,
`generateParallelDidWeb`), `path-handler.ts`, `driver.ts` and the top-level
`dereference` stay did:webvh-only. If upstream adds did:vh of its own,
reconcile with it then.

### migrateDID was declined

Upstream (`6714b11`, `24f3abb`, `51d86dc`) added `migrateDID`. It appends a
portable-move entry that renames a percent-encoded U-label DID to its A-label
form with the same SCID. It is built on a `nextDid` bypass threaded through
`prepareUpdateEntry`, plus a migration-only swap of the derived `did:web`
alias in `alsoKnownAs`.

This fork declined it. It never emitted percent-encoded U-label identifiers,
so there is nothing to migrate. The API would be permanent surface without a
caller. Of `51d86dc`, the service-id rewrite is already covered by
`rewriteSelfReferences`. The `generateParallelDidWeb` alias-source fix was
ported, so the alias list comes from the original document's `alsoKnownAs`.

**When porting:** upstream changes to `migrateDID`, `MigrateDIDOptions`, the
`nextDid` parameter, or the migration-only alias swap are N/A. Future sweeps
should not re-raise them.

### Historical selectors return a clean snapshot

Upstream (`c07e2a9`) decorates every historical result with `invalidDid`
when a later log entry fails validation. This fork returns the selected
snapshot with `error` undefined when the snapshot itself is valid, since the
later entry's failure says nothing about the requested version. The one
exception is an unmet witness threshold, which decorates the snapshot with
`invalidDid` (see `finalizeResolutionChecks` in
`method.v1.0.resolution.ts`). Which versions are enforced matches upstream:
after a successful traversal every version's threshold is enforced, so a
historical snapshot is decorated when any later version lacks its proofs;
after a failed traversal only the selected version and its predecessors are
enforced, over the validated prefix of the log. Witness retrieval failures
and post-deactivation entries throw as upstream does.

**When porting:** keep the Stage 2 catch in `resolveV1Log` free of error
decoration, and adapt upstream tests that assert `error: 'invalidDid'` on a
clean historical snapshot to assert `error` undefined. Future sweeps should
not re-raise `c07e2a9`'s decoration change.

### Witness signing API

Upstream's blind `signWitnessProofEntry` / `signWitnessProofEntries` (sign a
`versionId` for every witness in a map of signers, no validation) were
removed here as upstream removed them (`9956d8c`). The validating
`signWitnessProofEntry` lives in `src/witness-signing.ts` and is built on
`resolveWitnessCandidateRequirement` in the resolver rather than on upstream's
`resolveLogWithWitnessResults` / `core/witness-requirements.ts`, which this
fork does not have. `createWitnessProof` is kept as the exported primitive and
is what tests use to build proof fixtures.

**When porting:** upstream changes to `signWitnessProofEntry` land in
`src/witness-signing.ts`; changes to its candidate validation land in
`resolveWitnessCandidateRequirement`. Upstream's `WitnessRequirement` result
shape and `getWitnessRequirements` / `verifyWitnessProofs` remain declined.

### Authored `didDocument` mode is stricter than upstream

Upstream's `prepareUpdateEntry` selects its authored-document branch whenever
`didDocument` is set and silently ignores any overlay option passed alongside
it, and its "any overlay supplied" test lists only some of them (it omits
`capabilityDelegation`, `capabilityInvocation`, and this fork's
`additionalContext`). This fork keeps two derived lists in
`method.v1.0.entries.ts`:

- `DOC_REPLACEMENT_OPTIONS` -- the options that replace part of a document the
  caller has already authored in full (`verificationMethods`, `services`,
  `alsoKnownAs`, `context`, and all five verification relationships).
  `assertNoAuthoredDocumentOverlay` throws when any of them is combined with
  `didDocument`, in `createDID` as well as `updateDID`.
- `DOC_OVERLAY_OPTIONS` -- that list plus `additionalContext`, used only for
  `updateDID`'s branch test (any of them selects overlay mode).

The two append-style options are deliberately outside the exclusion list:
`additionalContext` appends to whatever `@context` an authored document
carries, and `alsoKnownAsWeb` appends the parallel `did:web` alias, so both
compose with `didDocument` in both operations. This fork also validates the
authored document's `id` on update: it must be present, and must name either
the DID being updated or, on a portable move, the DID being moved from.

**When porting:** keep both lists and the throw. An upstream change that adds a
new document-shaping option to `updateDID` must add it to
`DOC_REPLACEMENT_OPTIONS` (if it replaces) or `DOC_OVERLAY_OPTIONS` (if it
appends), or it will silently be ignored in authored mode.

Upstream's v3.0 line (`059f5a5`, "remove deprecated interfaces and methods")
makes `didDocument` mandatory and deletes the overlay options, `createDIDDoc`,
`normalizeVMs`, and `createVMID`. Declined: this fork keeps both modes, and
`did-cli-typescript` and `examples/signer.ts` depend on the overlay options.
Its follow-ups (`38d556b`, `85ee316`, `0f69892`, the v3.0 docs) and its
acceptance of `{SCID}`/`{DID}` placeholders in an authored update document are
declined with it. Future sweeps should not re-raise them.

### `additionalContext` was added beside the `context` option

`createDID`/`updateDID` accept an `additionalContext` option this fork added:
an array of context entries appended (deduplicated) after `BASE_CONTEXT` on
create, or after the prior entry's carried-forward `@context` on update.
Upstream has only the wholesale-override `context` option, which this fork
keeps unchanged; the two are mutually exclusive and passing both throws.
`BASE_CONTEXT` is also exported from the package index here, which upstream
does not do.

**When porting:** an upstream change that threads the `context` option through
a new path must thread `additionalContext` through it too (and call
`assertContextOptions` where the options are consumed). If upstream ever mints
an option named `additionalContext` of its own, the upstream one wins: drop
this fork's version, or alias it to upstream's, rather than keeping two.

### The standalone CLI was removed

Upstream ships a CLI (`src/cli.ts`, published as the `didwebvh` bin) wrapping the
library operations with file/env I/O. This fork deleted it: there is no
`src/cli.ts`, no `cli` npm script, no `bin` entry, and no `test/cli-e2e.test.ts`.
CLI workflows live in the separate `did-cli-typescript` project, which consumes
this library's public API (`resolveDID`, `deriveNextKeyHash`, `Signer`/`Verifier`,
etc.) from npm. Removing the CLI also dropped `@stablelib/ed25519` from runtime
`dependencies` (it was only imported by the unbundled CLI) to `devDependencies`.

**When porting:** upstream changes to `src/cli.ts`, the `bin`/`cli` entries, or
CLI tests are **N/A** -- dropped. Upstream changes that touch both the CLI and
the library API (e.g. a new option threaded through `createDID`/`updateDID`) keep
only the library-side change.

### The legacy v0.5 spec implementation was removed

Upstream supports both `did:webvh:1.0` and the legacy `did:webvh:0.5` spec via
`src/method_versions/method.v0.5.ts`, with `src/method.ts` routing operations by
detected version. This fork deleted the v0.5 module; `src/method.ts` always
delegates to the v1.0 implementation, which rejects logs declaring a `method`
value other than `did:webvh:1.0` or `did:webvh:1.1`.

**When porting:** upstream changes to `method.v0.5.ts` are dropped. Upstream
changes to the version-routing logic in `method.ts` map onto this fork's flat
delegation (usually only the v1.0 branch is relevant).

Upstream PR #159 (legacy-resolution support, i.e. resolving logs that begin
under v0.5 and upgrade to v1.0) was reviewed and declined for this fork --
it depends on the removed v0.5 module and this fork intentionally rejects
pre-1.0 logs. Future upstream sweeps should not re-raise it.

### Controlled-mode resolution was moved to examples

Upstream's `resolveDID` consults the `DID_VERIFICATION_METHODS` env var (via
`getActiveDIDs`) and, for "controlled" DIDs, reads the log from a local
`./src/routes/` directory instead of fetching over HTTPS; it returns a
`controlled` field in its result. This fork removed all of that from the
library: `resolveDID` always resolves over HTTPS and returns no `controlled`
field, `fetchLogFromIdentifier` has no `controlled` parameter, and
`getActiveDIDs` does not exist. The equivalent logic lives in
`resolveDIDLocalFirst` / `readLocalDIDLog`
in [examples/express-resolver.ts](examples/express-resolver.ts). It reads logs
from an `examples/routes/` directory, which ships no fixture data.

**When porting:** upstream changes to `getActiveDIDs`, the `controlled` branch
of `fetchLogFromIdentifier`, the `controlled` result field, or `src/routes/` map
to `examples/express-resolver.ts` (or are dropped if they only serve the
in-library mechanism).

### Implicit `#files` / `#whois` services are not injected

Upstream appends default `#files` and `#whois` services to resolved DID
documents: `resolveDIDFromLog` pushes them onto `doc.service` for every log
entry (guarded by a `serviceFragmentExists` check), and `generateParallelDidWeb`
injects the HTTPS-endpoint variants into the parallel `did:web` document. This
fork removed all of it: both functions now pass the DID document's `service`
array through unmodified. The `serviceFragmentExists` helper (`src/utils.ts`),
the `ServiceFragment` enum, and the `SERVICE_TYPE_RELATIVE_REF`,
`SERVICE_TYPE_LINKED_VP`, and `CONTEXT_LINKED_VP` constants (`src/constants.ts`)
were deleted along with it.

**When porting:** upstream changes to implicit-service injection in
`resolveDIDFromLog` or `generateParallelDidWeb` -- or to `serviceFragmentExists`
or the dropped service-type/context constants -- are **N/A**. Upstream changes
that genuinely alter `service` passthrough (validation, ordering) still apply,
minus the injection step.

### `http://localhost` is allowed for local testing

Upstream (PR that landed `8ebada3`, "remove special-casing for localhost,
enforce HTTPS") rejects all `http:` URLs and always builds resolution URLs with
the `https` scheme. This fork deliberately keeps an `http://localhost` escape
hatch for local development and testing: `parseCanonicalAddress` only rejects
`http:` when the host is **not** `localhost`, and `toASCII` / `getBaseUrl` in
[src/utils.ts](src/utils.ts) emit `http` for `localhost` and `https` for every
other host. Non-local hosts are still HTTPS-only, matching upstream.

**When porting:** upstream changes that tighten HTTPS enforcement should preserve
this `localhost`-only `http` exception -- keep the `hostname !== 'localhost'`
guard in `parseCanonicalAddress` and the `localhost` scheme selection in
`toASCII` / `getBaseUrl` rather than reverting to upstream's unconditional
`https`.

### Build system is plain tsc, not esbuild

Upstream builds with `scripts/build.ts` (esbuild) into four targets (`dist/esm`,
`dist/cjs`, `dist/browser`, `dist/cli`) plus a generated `dist/package.json`.
This fork deleted that script; `npm run build` is `tsc` emitting a single flat
ESM target with declarations to `dist/`, and there is no CJS entry point (
Node >= 20.19 can `require()` ESM).

**When porting:** upstream changes to `scripts/build.ts` usually have no fork
equivalent; genuine build-config changes map to `tsconfig.json` (build) or
`tsconfig.dev.json` (type-checking `test/`). Upstream changes to the `exports`/
`main`/`browser` fields in `package.json` must be re-expressed against this
fork's single-target map.

### Relative imports require explicit .js extensions

This fork compiles with `moduleResolution: nodenext`, so every relative import
in `src/` and `test/` carries a `.js` extension (`from './utils.js'`). Upstream
uses extensionless imports (`from './utils'`). **When porting:** add `.js` to
relative import specifiers in any copied code, then run `npm run lint:fix` (
Biome's import ordering can shift once extensions are added).

### DID document types are in-house, not `did-resolver`

Upstream (`c5d82f7`, `f0149d0`) replaced its local `DIDDoc`,
`VerificationMethod`, and `ServiceEndpoint` types with the ones from the
`did-resolver` package. This fork keeps its own looser `DIDDoc` in
[src/interfaces.ts](src/interfaces.ts) and uses `@interop/data-integrity-core`'s
`IDIDDocument` / `IDIDResolutionResult` for the spec envelope, with the single
cast at that boundary in [src/resolver-result.ts](src/resolver-result.ts).
Adding `did-resolver` would duplicate an in-house type package.

**When porting:** skip upstream changes whose only effect is to swap in
`did-resolver` types. Port any behavior change riding along with them onto the
fork's own types.

### Dependency divergences

- Removed unused runtime deps: `cookie`, `glob`, `js-yaml`; removed unused dev
  deps: `esbuild`, `@sinclair/typebox`, `@types/express`.
- `@stablelib/ed25519` is a **devDependency** here (used only by tests and the
  `examples/`); upstream also lists it as a devDependency. (It was briefly a
  runtime dep while the standalone CLI existed -- see "The standalone CLI was
  removed" below.)
- Per-port rule of thumb: if an upstream PR adds a dependency, check whether it
  is actually imported by `src/` before accepting it.

### Bun was removed

Upstream historically used Bun for building/testing; this fork is npm + tsx +
Vitest only. Port any `bun`/`bunx` invocations to their `npm`/`npx`/`tsx`
equivalents. (Runtime Bun support is unaffected: `isNodeEnvironment` in
`src/utils.ts` still treats Bun as Node-like for consumers who run on Bun.)

### Misc deletions

`src/global.d.ts` (unused module declarations) and the `getFS()`
require/import-probing fallbacks in `src/utils.ts` were removed -- `getFS()` is
now a plain guarded `import('node:fs')`. Upstream patches to those areas likely
don't apply.

### Porting checklist

1. Apply the upstream diff, translating per the divergences above.
2. `npm run lint:fix`, then `npm run check`, `npm run build`, `npm test`.
3. Record the port in `CHANGELOG.md` (use `TBD` as the date for unreleased
   entries) with a reference to the upstream PR number.

`npm run check` is the only thing that type-checks `test/` -- Vitest transpiles
each test file in isolation and never cross-checks types, so a test file can pass
its own assertions while referencing an option that no longer exists. When a port
renames or removes a public option, sweep **all** of `test/` for the old name, not
just the files the upstream diff touched. (`npm test` runs `check` first, and a
Stop hook in [.claude/settings.json](.claude/settings.json) runs it again, so a
missed call site fails locally rather than in CI.)
