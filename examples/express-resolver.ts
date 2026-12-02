import { readFile } from 'node:fs/promises';
import { MultibaseEncoding, multibaseEncode, readLogFromString, resolveDID } from '@interop/did-method-webvh';
import type {
  DIDDoc,
  DIDLog,
  ResolutionOptions,
  SigningInput,
  SigningOutput,
  Verifier,
} from '@interop/did-method-webvh/types';
import { verify } from '@stablelib/ed25519';
import express from 'express';

// Directory this resolver serves DID logs and attached resources from
const ROUTES_DIR = new URL('routes/', import.meta.url);

// DIDs controlled by this server, taken from the DID_VERIFICATION_METHODS
// env var (base64-encoded JSON array of verification methods, as written
// by the didwebvh CLI).
const getActiveDIDs = (): string[] => {
  const encoded = process.env.DID_VERIFICATION_METHODS;
  if (!encoded) return [];
  try {
    const vms = JSON.parse(Buffer.from(encoded, 'base64').toString('utf8'));
    return vms.map((vm: { id: string; controller?: string }) => vm.controller || vm.id.split('#')[0]);
  } catch {
    return [];
  }
};
const ACTIVE_DIDS = getActiveDIDs();

const readLocalDIDLog = async (did: string): Promise<DIDLog> => {
  const didParts = did.split(':');
  const fileIdentifier = didParts.slice(4).join(':');
  const logUrl = new URL(`${fileIdentifier || '.well-known'}/did.jsonl`, ROUTES_DIR);
  const text = (await readFile(logUrl, 'utf8')).trim();
  if (!text) return [];
  return readLogFromString(text);
};

// Resolve a DID, serving DIDs this server controls from the local routes
// directory instead of fetching them over HTTPS. Returns a DID Resolution
// Result envelope, with `controlled` riding along as a non-standard extension.
const resolveDIDLocalFirst = async (did: string, options: ResolutionOptions = {}) => {
  const controlled = ACTIVE_DIDS.includes(did);
  const result = await resolveDID(did, {
    ...options,
    resolveControlledDid: async (requested) => (controlled ? readLocalDIDLog(requested) : undefined),
  });
  return { ...result, controlled };
};

class ExpressVerifier implements Verifier {
  private verificationMethodId: string;
  private publicKey: Uint8Array;

  constructor(keyId: string, verificationMethodId: string) {
    this.verificationMethodId = verificationMethodId;
  }

  async sign(input: SigningInput): Promise<SigningOutput> {
    throw new Error('Not implemented');
  }

  // A custom verifier sets its own acceptance rules. This one uses
  // `@stablelib/ed25519`, which can differ from the library's
  // `defaultWebvhLogVerifier` (strict `@noble/curves` verification) on
  // edge-case keys and signatures. Omit the `verifier` option to get the
  // default.
  async verify(signature: Uint8Array, message: Uint8Array, publicKey: Uint8Array): Promise<boolean> {
    try {
      return verify(publicKey, message, signature);
    } catch (error) {
      return false;
    }
  }

  getVerificationMethodId(): string {
    return this.verificationMethodId;
  }

  getPublicKey(): Uint8Array {
    return this.publicKey;
  }

  getPublicKeyMultibase(): string {
    return multibaseEncode(this.publicKey, MultibaseEncoding.BASE58_BTC);
  }
}

const expressVerifier = new ExpressVerifier('key-prod-1', 'did:example:123#key-1');

const app = express();
const port = process.env.PORT ? parseInt(process.env.PORT, 10) : 8000;

const WELL_KNOWN_ALLOW_LIST = ['did.jsonl'];

const getFile = async ({
  params: { path, file },
  isRemote = false,
  didDocument,
}: {
  params: { path: string; file: string };
  isRemote?: boolean;
  didDocument?: DIDDoc;
}) => {
  try {
    if (isRemote) {
      let serviceEndpoint;

      if (file === 'whois') {
        const whoisService = didDocument?.service?.find((s: any) => s.id === '#whois');

        if (whoisService?.serviceEndpoint) {
          serviceEndpoint = whoisService.serviceEndpoint;
        }
      } else {
        const filesService = didDocument?.service?.find((s: any) => s.id === '#files');

        if (filesService?.serviceEndpoint) {
          serviceEndpoint = filesService.serviceEndpoint;
        }
      }

      if (!serviceEndpoint) {
        const cleanDomain = path.replace('.well-known/', '');
        serviceEndpoint = `https://${cleanDomain}`;

        if (file === 'whois') {
          serviceEndpoint = `${serviceEndpoint}/whois.vp`;
        }
      }
      serviceEndpoint = serviceEndpoint.replace(/\/$/, '');
      const url = file === 'whois' ? serviceEndpoint : `${serviceEndpoint}/${file}`;

      const response = await fetch(url);
      if (!response.ok) {
        if (response.status === 404) {
          throw new Error('Error 404: Not Found');
        }
        throw new Error(`Error ${response.status}: ${response.statusText}`);
      }
      return response.text();
    }
    if (file === 'whois') {
      file = 'whois.vp';
    }
    const filePath = WELL_KNOWN_ALLOW_LIST.some((f) => f === file)
      ? new URL(`.well-known/${file}`, ROUTES_DIR)
      : path
        ? new URL(`${path}/${file}`, ROUTES_DIR)
        : new URL(file, ROUTES_DIR);
    return await readFile(filePath, 'utf8');
  } catch (e: unknown) {
    console.error(e);
    throw new Error(`Failed to resolve File: ${e instanceof Error ? e.message : String(e)}`);
  }
};

app.get('/health', (req, res) => {
  res.send('ok');
});

app.get('/resolve/:id', async (req, res) => {
  try {
    const id = req.params.id;
    if (!id) {
      return res.status(400).json({
        error: 'No id provided',
      });
    }

    const [didPart, ...pathParts] = id.split('/');
    if (pathParts.length === 0) {
      const options = {
        versionNumber: req.query.versionNumber ? parseInt(req.query.versionNumber as string, 10) : undefined,
        versionId: req.query.versionId as string,
        versionTime: req.query.versionTime ? new Date(req.query.versionTime as string) : undefined,
        verificationMethod: req.query.verificationMethod as string,
        verifier: expressVerifier,
      };

      console.log(`Resolving DID ${didPart} with HSM verifier`);
      const result = await resolveDIDLocalFirst(didPart, options);
      return res.json(result);
    }

    const { didDocument, controlled } = await resolveDIDLocalFirst(didPart, { verifier: expressVerifier });

    const didParts = (didDocument?.id ?? didPart).split(':');
    const domain = didParts[didParts.length - 1];
    const fileIdentifier = didParts[didParts.length - 2];

    const fileContent = await getFile({
      params: {
        path: !controlled ? domain : fileIdentifier,
        file: pathParts.join('/'),
      },
      isRemote: !controlled,
      // The envelope's IDIDDocument is structurally stricter than DIDDoc.
      didDocument: (didDocument as unknown as DIDDoc) ?? undefined,
    });

    res.send(fileContent);
  } catch (error: unknown) {
    console.error('Error resolving identifier:', error);
    res.status(400).json({
      error: 'Resolution failed',
      details: error instanceof Error ? error.message : String(error),
    });
  }
});

app.get('/resolve/:id/*splat', async (req, res) => {
  try {
    const splat = req.params.splat as string[];
    const fileContent = await getFile({
      params: {
        path: splat.slice(0, -1).join('/'),
        file: splat[splat.length - 1],
      },
      isRemote: false,
    });
    res.send(fileContent);
  } catch (error) {
    res.status(404).json({
      error: 'Failed to resolve File',
      details: error instanceof Error ? error.message : String(error),
    });
  }
});

app.get('/.well-known/*splat', async (req, res) => {
  try {
    const file = (req.params.splat as string[]).join('/');
    const fileContent = await getFile({
      params: {
        path: '.well-known',
        file,
      },
      isRemote: false,
    });
    res.send(fileContent);
  } catch (error) {
    res.status(404).json({
      error: 'Failed to resolve File',
      details: error instanceof Error ? error.message : String(error),
    });
  }
});

app.listen(port, () => {
  console.log(`🔍 Resolver is running at http://localhost:${port}`);
});
