/**
 * Default did:webvh history-log verifier.
 *
 * Lives in its own module so the core API ({@link createDID} / {@link updateDID}
 * / {@link resolveDIDFromLog} / {@link deactivateDID}) can default `verifier` to
 * it without depending on the did-io driver. `driver.ts` re-exports it for
 * backward compatibility.
 */
import { fromRaw, isSupportedAlgorithm } from '@interop/mldsa-multikey';
import { ed25519 } from '@noble/curves/ed25519.js';
import type { KeyAlgorithm, Verifier } from './interfaces.js';

/**
 * Default did:webvh history-log verifier. The resolver passes the raw public
 * key (multicodec header already stripped) and the key algorithm, and this
 * verifies the signature directly.
 *
 * Ed25519 (the default when `algorithm` is omitted) uses `@noble/curves`.
 * `zip215: false` selects noble's strict verification. It rejects
 * non-canonical point encodings, as RFC 8032 requires. It also rejects
 * small-order public keys, which is noble's own addition and not an RFC 8032
 * rule. The upstream didwebvh-ts verifier uses the same setting. Strict mode
 * still checks the cofactored equation, so it can differ on crafted
 * signatures from a verifier that checks the cofactorless one.
 *
 * There is deliberately no catch-all on the Ed25519 path: `ed25519.verify`
 * returns `false` for a clean signature mismatch and throws only for
 * programming errors (wrong types or lengths, cross-realm `Uint8Array`s).
 * Swallowing those throws once masked a realm bug as a misleading "proof
 * failed verification", so they are left to propagate.
 *
 * ML-DSA-44, ML-DSA-65 and ML-DSA-87 use `@interop/mldsa-multikey`, whose
 * verifier returns `false` for any signature that does not verify. Importing
 * the key throws for a public key of the wrong length.
 */
export const defaultWebvhLogVerifier: Verifier = {
  async verify(
    signature: Uint8Array,
    message: Uint8Array,
    publicKey: Uint8Array,
    algorithm: KeyAlgorithm = 'Ed25519'
  ): Promise<boolean> {
    if (algorithm === 'Ed25519') {
      return ed25519.verify(signature, message, publicKey, { zip215: false });
    }
    if (!isSupportedAlgorithm(algorithm)) {
      throw new Error(`Unsupported key algorithm: ${algorithm}`);
    }
    const keyPair = await fromRaw({ algorithm, publicKey });
    return keyPair.verifier().verify({ data: message, signature });
  },
};
