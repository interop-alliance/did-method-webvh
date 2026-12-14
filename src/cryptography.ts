import type { ISigner } from '@interop/data-integrity-core';
import { VerificationMethodError } from '@interop/data-integrity-core';
import {
  createMldsaVerifyData,
  cryptosuiteForCodec,
  DEFAULT_CRYPTOSUITES,
  requireCryptosuite,
} from './cryptosuites.js';
import type {
  DataIntegrityCryptosuite,
  DataIntegrityProof,
  DataIntegrityProofPurpose,
  DataIntegrityProofTemplate,
  KeyAlgorithm,
  ResolveVerificationMethod,
  SignableDocument,
  Signer,
  SignerOptions,
  SigningInput,
  SigningOutput,
  VerificationMethod,
  Verifier,
} from './interfaces.js';
import { concatBuffers } from './utils/buffer.js';
import { canonicalizeStrict } from './utils/canonicalize.js';
import { createHash } from './utils/crypto.js';
import { didKeyVerificationMethodId, parseDidKeyVerificationMethod } from './utils/did-key.js';
import { createDate } from './utils/iso8601-datetime.js';
import { decodeMultikey, multibaseEncode } from './utils/multiformats.js';

/**
 * The cryptosuite for a proof's verification method: the suite of the key
 * type when it is a `did:key` DID URL. An id that is not a `did:key`, or
 * whose multikey does not decode to a known key type, gets
 * `eddsa-jcs-2022`. A `did:key` of a known key type that no suite signs
 * with, such as X25519, throws.
 */
function cryptosuiteForVerificationMethod(verificationMethod: string): DataIntegrityCryptosuite {
  let codec: number;
  try {
    const { keyMultibase } = parseDidKeyVerificationMethod(verificationMethod);
    codec = decodeMultikey({ multikey: keyMultibase }).codec;
  } catch {
    return DEFAULT_CRYPTOSUITES[0];
  }
  try {
    return cryptosuiteForCodec(codec).name;
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    throw new Error(`Cannot create a proof for ${verificationMethod}: ${message}`);
  }
}

/**
 * Creates a Data Integrity proof template from explicit input values. The
 * cryptosuite follows the key type of a `did:key` verification method:
 * `eddsa-jcs-2022` for Ed25519, `mldsa44-jcs-2024` for ML-DSA-44,
 * `mldsa65-jcs-2024` for ML-DSA-65 and `mldsa87-jcs-2024` for ML-DSA-87. A
 * verification method id that is not a `did:key`, or whose key does not
 * decode, gets `eddsa-jcs-2022`. A `did:key` of another known key type
 * (X25519, P-256 and so on) throws.
 */
export const createDataIntegrityProofTemplate = (options: {
  verificationMethod: string;
  created?: string;
  proofPurpose?: DataIntegrityProofPurpose;
  id?: string;
}): DataIntegrityProofTemplate => {
  return {
    ...(options.id ? { id: options.id } : {}),
    type: 'DataIntegrityProof',
    cryptosuite: cryptosuiteForVerificationMethod(options.verificationMethod),
    verificationMethod: options.verificationMethod,
    created: options.created ?? createDate(),
    proofPurpose: options.proofPurpose ?? 'assertionMethod',
  };
};

/**
 * Signs a document using a proof template and returns a complete DataIntegrityProof.
 */
export const signDataIntegrityProof = async <TDocument>(
  document: TDocument,
  proofTemplate: DataIntegrityProofTemplate,
  signer: Signer<TDocument>
): Promise<DataIntegrityProof> => {
  const { proofValue } = await signer.sign({ document, proof: proofTemplate });

  const verificationMethod = proofTemplate.verificationMethod;
  if (!verificationMethod) {
    throw new Error('Data Integrity proof is missing verificationMethod');
  }

  if (!proofValue) {
    throw new Error('Data Integrity proof is missing proofValue');
  }

  // `id` is emitted only when the template carries one; an unconditional
  // `id: undefined` would leave an own key on every serialized log entry proof.
  return {
    ...(proofTemplate.id ? { id: proofTemplate.id } : {}),
    type: proofTemplate.type,
    cryptosuite: proofTemplate.cryptosuite,
    verificationMethod,
    created: proofTemplate.created,
    proofValue,
    proofPurpose: proofTemplate.proofPurpose,
  };
};

/**
 * Prepares data for signing by hashing and concatenating the document and proof
 * @param document - The document to sign
 * @param proof - The proof object
 * @returns The prepared data for signing as a Uint8Array
 */
export const prepareDataForSigning = async (
  document: unknown,
  proof: DataIntegrityProofTemplate,
  precomputed?: { documentHash?: Uint8Array }
): Promise<Uint8Array> => {
  const dataHash = precomputed?.documentHash ?? (await hashCanonicalDocument(document));
  const proofHash = await hashCanonicalDocument(proof);
  return concatBuffers(proofHash, dataHash);
};

/** SHA-256 over the JCS canonicalization of a value (the eddsa-jcs-2022 hash side). */
export const hashCanonicalDocument = async (value: unknown): Promise<Uint8Array> => {
  return createHash(canonicalizeStrict(value));
};

/**
 * The bytes a proof signs: the signing input of the proof's cryptosuite for
 * `document` and the proof options `proof` (without `proofValue`). For
 * `eddsa-jcs-2022` this is {@link prepareDataForSigning}. For the ML-DSA
 * suites it is the `createVerifyData` output of `@interop/mldsa-signature`.
 * `documentHash`, a precomputed eddsa-jcs-2022 document hash, is used only
 * by that suite.
 *
 * @param document The document the proof secures, without its `proof`.
 * @param proof The proof options.
 * @param [precomputed.documentHash] The SHA-256 hash of the JCS document.
 * @returns The bytes to sign or verify.
 */
export async function createSigningInput(
  document: unknown,
  proof: DataIntegrityProofTemplate,
  precomputed?: { documentHash?: Uint8Array }
): Promise<Uint8Array> {
  const { createVerifyCryptosuite } = requireCryptosuite(proof.cryptosuite);
  if (createVerifyCryptosuite) {
    return createMldsaVerifyData(createVerifyCryptosuite, document, proof);
  }
  return prepareDataForSigning(document, proof, precomputed);
}

/**
 * The webvh proof-shape rule (`DataIntegrityProof` / `assertionMethod` / a
 * cryptosuite in `cryptosuites`), checked in one place; `message` renders
 * each caller's error wording for the failing field.
 */
export const validateWebvhProofShape = (
  proof: Pick<DataIntegrityProof, 'type' | 'proofPurpose' | 'cryptosuite'>,
  cryptosuites: readonly DataIntegrityCryptosuite[],
  message: (field: 'type' | 'proofPurpose' | 'cryptosuite', value: string) => string
): void => {
  if (proof.type !== 'DataIntegrityProof') {
    throw new Error(message('type', proof.type));
  }
  if (proof.proofPurpose !== 'assertionMethod') {
    throw new Error(message('proofPurpose', proof.proofPurpose));
  }
  if (!cryptosuites.includes(proof.cryptosuite)) {
    throw new Error(message('cryptosuite', proof.cryptosuite));
  }
};

/**
 * Resolves a proof's verification method to its `publicKeyMultibase`.
 *
 * @throws {VerificationMethodError} With code `notFound` when the resolver
 *   returns no method, or one without a public key.
 */
export const resolvePublicKeyMultibase = async (
  resolveVM: ResolveVerificationMethod,
  verificationMethod: string
): Promise<string> => {
  const vm = await resolveVM(verificationMethod);
  if (!vm?.publicKeyMultibase) {
    throw new VerificationMethodError(`Verification Method ${verificationMethod} not found`, {
      code: 'notFound',
      verificationMethod,
    });
  }
  return vm.publicKeyMultibase;
};

/**
 * Abstract base class for signers
 * Users should extend this class to implement their own signing logic
 */
export abstract class AbstractCrypto implements Signer, Verifier {
  protected verificationMethod?: VerificationMethod | null;
  protected useStaticId: boolean;

  constructor(options: SignerOptions) {
    if (options.verificationMethod) {
      this.verificationMethod = options.verificationMethod;
    }
    this.useStaticId = options.useStaticId !== undefined ? options.useStaticId : true;
  }

  /**
   * Sign the input data
   * @param input - The signing input containing the document and proof
   * @returns The signing output containing the proof value
   */
  abstract sign(input: SigningInput): Promise<SigningOutput>;

  /**
   * Verify a signature
   * @param signature - The signature to verify
   * @param message - The message to verify
   * @param publicKey - The public key to verify the signature with
   * @param algorithm - The key algorithm, always passed by this library
   */
  abstract verify(
    signature: Uint8Array,
    message: Uint8Array,
    publicKey: Uint8Array,
    algorithm?: KeyAlgorithm
  ): Promise<boolean>;

  /**
   * Get the verification method ID
   * The default did:key ID is `did:key:<multikey>#<multikey>` for an Ed25519
   * key and `did:key:<multikey>#vm` for an ML-DSA key. It can be supplied in
   * updateKeys to createDID, updateDID, or deactivateDID; those APIs store its
   * bare multikey in the log. Derive nextKeyHashes from the bare
   * publicKeyMultibase, not this ID.
   * @returns The verification method ID
   */
  getVerificationMethodId(): string {
    if (!this.verificationMethod) {
      throw new Error('Verification method not set');
    }
    if (!this.useStaticId) {
      return this.verificationMethod.id || '';
    }
    return didKeyVerificationMethodId(this.verificationMethod.publicKeyMultibase ?? '');
  }
}

/**
 * Builds a {@link Signer} around an external signing primitive (KMS, HSM,
 * WebCrypto, hardware wallet) whose key is not raw bytes. Handles the two
 * pieces every such consumer otherwise re-implements: preparing the signing
 * input of the proof's cryptosuite via {@link createSigningInput}, and
 * multibase-encoding the resulting signature into a `proofValue` (base58btc
 * for Ed25519, base64url for ML-DSA).
 *
 * The verification-method id form is load-bearing: the resolver rejects proof
 * verification methods that do not start with `did:key:` and matches the
 * embedded multibase against the log's `updateKeys`. This factory emits
 * `did:key:<publicKeyMultibase>#<publicKeyMultibase>` for an Ed25519 key and
 * `did:key:<publicKeyMultibase>#vm` for an ML-DSA key.
 *
 * An `@interop/mldsa-multikey` key pair can be used through this factory, as
 * `{ publicKeyMultibase: keyPair.publicKeyMultibase, sign: keyPair.signer().sign }`,
 * or its `didKeySigner()` passed to {@link signerFromDidKeySigner}.
 *
 * @param publicKeyMultibase The signing key's `did:key` multibase: an Ed25519
 *   multikey (`z6Mk...`), or an ML-DSA-44 (`ukC...`), ML-DSA-65 (`ukS...`)
 *   or ML-DSA-87 (`uki...`) multikey.
 * @param sign Callback that signs the prepared bytes and returns the raw
 *   signature bytes.
 * @returns A `Signer` usable directly by `createDID` / `updateDID`.
 */
export function signerFromExternalKey({
  publicKeyMultibase,
  sign,
}: {
  publicKeyMultibase: string;
  sign(input: { data: Uint8Array }): Promise<Uint8Array>;
}): Signer {
  return signerOverRawSign({
    verificationMethodId: didKeyVerificationMethodId(publicKeyMultibase),
    sign,
  });
}

/**
 * Builds a {@link Signer} around a raw-bytes `ISigner` (the shape
 * `@interop/ed25519-verification-key`'s `signer()` and `didKeySigner()`
 * return, and `@interop/capability-agent`'s `getSigner()`): the signer's `id`
 * is taken verbatim as the proof's verification-method id, and its
 * `sign({ data })` signs the prepared bytes. The id must already be a form
 * the resolver accepts: `did:key:<publicKeyMultibase>#<publicKeyMultibase>`,
 * or `did:key:<publicKeyMultibase>#vm` for a base64url (ML-DSA) key, which is
 * the id `@interop/mldsa-multikey`'s `didKeySigner()` carries. A signer named
 * under any other id is refused here rather than at verification time.
 *
 * @param signer A raw-bytes signer carrying its own `did:key` id.
 * @returns A `Signer` usable directly by `createDID` / `updateDID`.
 */
export function signerFromDidKeySigner(signer: ISigner): Signer {
  try {
    parseDidKeyVerificationMethod(signer.id);
  } catch {
    throw new Error(
      'Signer id must be of the form did:key:<publicKeyMultibase>#<publicKeyMultibase>, or ' +
        `did:key:<publicKeyMultibase>#vm for a base64url (ML-DSA) key; got "${signer.id}".`
    );
  }
  return signerOverRawSign({
    verificationMethodId: signer.id,
    sign: (input) => signer.sign(input),
  });
}

function signerOverRawSign({
  verificationMethodId,
  sign,
}: {
  verificationMethodId: string;
  sign(input: { data: Uint8Array }): Promise<Uint8Array>;
}): Signer {
  return {
    async sign({ document, proof }) {
      const suite = requireCryptosuite(proof.cryptosuite);
      const data = await createSigningInput(document, proof);
      const signature = await sign({ data });
      // Re-wrap as a plain Uint8Array: a raw signer may hand back a Node
      // Buffer or a cross-realm view, which the multibase encoder's strict
      // byte check rejects.
      const bytes = new Uint8Array(signature.buffer, signature.byteOffset, signature.byteLength);
      return {
        proofValue: multibaseEncode(bytes, suite.proofValueEncoding),
      };
    },
    getVerificationMethodId() {
      return verificationMethodId;
    },
  };
}

/**
 * Creates a document signer from any Signer implementation
 * @param signer - The signer to use
 * @param verificationMethodId - The verification method ID to use when building proof templates
 * @returns A function that signs a document and returns the document with proof
 */
export const createDocumentSigner = <TDocument extends SignableDocument>(
  signer: Signer<TDocument>,
  verificationMethodId: string
) => {
  return async (doc: TDocument): Promise<TDocument & { proof: DataIntegrityProof }> => {
    try {
      const proofTemplate = createDataIntegrityProofTemplate({ verificationMethod: verificationMethodId });
      const proof = await signDataIntegrityProof(doc, proofTemplate, signer);

      return { ...doc, proof };
    } catch (e) {
      console.error(e);
      const message = e instanceof Error ? e.message : String(e);
      throw new Error(`Document signing failure: ${message}`);
    }
  };
};
