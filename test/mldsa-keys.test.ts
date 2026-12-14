import { from, generate } from '@interop/mldsa-multikey';
import { afterEach, describe, expect, test, vi } from 'vitest';
import { createDidWebvhDriver } from '../src/driver.js';
import type { DIDDoc, VerificationMethod } from '../src/interfaces.js';
import * as webvh from '../src/method.js';
import { logToJsonlString } from '../src/utils.js';
import * as vh from '../src/vh.js';
import { createDidVhDriver } from '../src/vh-driver.js';
import {
  asPublicVerificationMethods,
  createRoutedFetchMock,
  createTestSigner,
  createTestVerifier,
  generateTestVerificationMethod,
  nextSecond,
} from './utils.js';

const ALGORITHMS = ['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87'] as const;
const SECRET_ERROR = /private key material must not be included in DID documents/;

/** The public Multikey export of a fresh ML-DSA key pair, plus the pair itself. */
const newMldsaKey = async (algorithm: (typeof ALGORITHMS)[number]) => {
  const keyPair = await generate({ algorithm });
  const exported = (await keyPair.export({ publicKey: true })) as unknown as Record<string, string>;
  const { '@context': _context, id: _id, controller: _controller, ...rest } = exported;
  return { keyPair, vm: rest as unknown as VerificationMethod };
};

/** An Ed25519 key that signs the log (log proofs stay Ed25519 regardless of document keys). */
const newLogKey = async () => {
  const key = await generateTestVerificationMethod();
  return {
    key,
    signer: createTestSigner(key),
    verifier: createTestVerifier(key),
    updateKeys: [key.publicKeyMultibase!],
  };
};

const methods = [
  { name: 'did:webvh', api: webvh, extra: { address: 'example.com' } },
  { name: 'did:vh', api: vh as unknown as typeof webvh, extra: {} },
] as const;

describe.each(ALGORITHMS)('ML-DSA verification methods (%s)', (algorithm) => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  describe.each(methods)('$name', ({ api, extra, name }) => {
    test('createDID publishes the key and resolveDIDFromLog returns the same VM', async () => {
      const { vm } = await newMldsaKey(algorithm);
      const log = await newLogKey();
      const {
        did,
        doc,
        log: didLog,
      } = await api.createDID({
        ...extra,
        signer: log.signer,
        verifier: log.verifier,
        updateKeys: log.updateKeys,
        verificationMethods: [{ ...vm, purpose: 'assertionMethod' }],
      });

      const fragment = vm.publicKeyMultibase!.slice(-8);
      const expected = {
        id: `${did}#${fragment}`,
        type: 'Multikey',
        controller: did,
        publicKeyMultibase: vm.publicKeyMultibase,
      };
      expect(doc.verificationMethod).toEqual([expected]);
      expect(doc.assertionMethod).toEqual([`${did}#${fragment}`]);
      expect(JSON.stringify(doc)).not.toMatch(/secret/);

      const resolved = await api.resolveDIDFromLog(didLog, { verifier: log.verifier });
      expect(resolved.doc!.verificationMethod).toEqual([expected]);
      expect(resolved.doc!.assertionMethod).toEqual([`${did}#${fragment}`]);
      void name;
    });

    test("vmIdFragment: 'multibase' uses the full multibase as the fragment", async () => {
      const { vm } = await newMldsaKey(algorithm);
      const log = await newLogKey();
      const { did, doc } = await api.createDID({
        ...extra,
        signer: log.signer,
        verifier: log.verifier,
        updateKeys: log.updateKeys,
        verificationMethods: [{ ...vm, purpose: 'assertionMethod' }],
        vmIdFragment: 'multibase',
      });
      expect(doc.verificationMethod![0].id).toBe(`${did}#${vm.publicKeyMultibase}`);
      expect(doc.assertionMethod).toEqual([`${did}#${vm.publicKeyMultibase}`]);
    });

    test('updateDID adds an ML-DSA key beside an existing Ed25519 key', async () => {
      const { vm } = await newMldsaKey(algorithm);
      const log = await newLogKey();
      const edVm = asPublicVerificationMethods(log.key)[0];
      const created = await api.createDID({
        ...extra,
        signer: log.signer,
        verifier: log.verifier,
        updateKeys: log.updateKeys,
        verificationMethods: [edVm],
      });
      const updated = await api.updateDID({
        log: created.log,
        signer: log.signer,
        verifier: log.verifier,
        updated: nextSecond(created.log),
        verificationMethods: [edVm, { ...vm, purpose: 'assertionMethod' }],
      });

      const resolved = await api.resolveDIDFromLog(updated.log, { verifier: log.verifier });
      const keys = resolved.doc!.verificationMethod!.map((m: VerificationMethod) => m.publicKeyMultibase);
      expect(keys).toEqual([edVm.publicKeyMultibase, vm.publicKeyMultibase]);
      const mldsa = resolved.doc!.verificationMethod![1];
      expect(mldsa).toMatchObject({ type: 'Multikey', controller: created.did });
      expect(resolved.doc!.assertionMethod).toEqual([mldsa.id]);
    });

    test('an authored didDocument carries an ML-DSA key through create and update', async () => {
      const { vm } = await newMldsaKey(algorithm);
      const second = await newMldsaKey(algorithm);
      const log = await newLogKey();
      const authored = (id: string, key: VerificationMethod): DIDDoc => ({
        '@context': ['https://www.w3.org/ns/did/v1.1', 'https://w3id.org/security/multikey/v1'],
        id,
        verificationMethod: [{ ...key, id: `${id}#mldsa`, controller: id }],
        assertionMethod: [`${id}#mldsa`],
      });
      const created = await api.createDID({
        ...extra,
        signer: log.signer,
        verifier: log.verifier,
        updateKeys: log.updateKeys,
        didDocument: authored('{DID}', vm),
      });
      expect(created.doc.verificationMethod![0]).toMatchObject({
        id: `${created.did}#mldsa`,
        type: 'Multikey',
        publicKeyMultibase: vm.publicKeyMultibase,
      });

      const updated = await api.updateDID({
        log: created.log,
        signer: log.signer,
        verifier: log.verifier,
        updated: nextSecond(created.log),
        didDocument: authored(created.did, second.vm),
      });
      const resolved = await api.resolveDIDFromLog(updated.log, { verifier: log.verifier });
      expect(resolved.doc!.verificationMethod![0].publicKeyMultibase).toBe(second.vm.publicKeyMultibase);
    });

    test('the resolved VM verifies a signature from the original key pair', async () => {
      const { vm, keyPair } = await newMldsaKey(algorithm);
      const log = await newLogKey();
      const created = await api.createDID({
        ...extra,
        signer: log.signer,
        verifier: log.verifier,
        updateKeys: log.updateKeys,
        verificationMethods: [{ ...vm, purpose: 'assertionMethod' }],
      });
      const resolved = await api.resolveDIDFromLog(created.log, { verifier: log.verifier });
      const resolvedVm = resolved.doc!.verificationMethod![0];

      const data = new TextEncoder().encode('post-quantum payload');
      const signature = await keyPair.signer.call(Object.assign(keyPair, { id: resolvedVm.id })).sign({ data });
      const verifier = (
        await from({ key: { '@context': 'https://w3id.org/security/multikey/v1', ...resolvedVm } as never })
      ).verifier();
      expect(await verifier.verify({ data, signature })).toBe(true);
      expect(await verifier.verify({ data: new TextEncoder().encode('other'), signature })).toBe(false);
    });

    test.each([
      ['create', 'flat'],
      ['create', 'nested'],
      ['update', 'flat'],
      ['update', 'nested'],
      ['createAuthored', 'flat'],
      ['updateAuthored', 'nested'],
    ])('%s rejects secretSeedMultibase (%s)', async (operation, shape) => {
      const { keyPair } = await newMldsaKey(algorithm);
      const log = await newLogKey();
      const secretVm = (await keyPair.export({ publicKey: true, secretKey: true })) as unknown as Record<
        string,
        string
      >;
      expect(secretVm.secretSeedMultibase).toBeDefined();
      const { '@context': _c, id: _i, controller: _t, ...withSecret } = secretVm;
      const leaky = (shape === 'nested'
        ? { type: 'Multikey', nested: withSecret }
        : withSecret) as unknown as VerificationMethod;
      const base = { signer: log.signer, verifier: log.verifier, updateKeys: log.updateKeys };
      const clean = await api.createDID({
        ...extra,
        ...base,
        verificationMethods: asPublicVerificationMethods(log.key),
      });
      const authored = (id: string): DIDDoc => ({
        '@context': ['https://www.w3.org/ns/did/v1.1'],
        id,
        verificationMethod: [{ ...leaky, id: `${id}#k`, controller: id }],
      });

      let attempt: Promise<unknown>;
      if (operation === 'create') {
        attempt = api.createDID({ ...extra, ...base, verificationMethods: [leaky] });
      } else if (operation === 'update') {
        attempt = api.updateDID({
          ...base,
          log: clean.log,
          updated: nextSecond(clean.log),
          verificationMethods: [leaky],
        });
      } else if (operation === 'createAuthored') {
        attempt = api.createDID({ ...extra, ...base, didDocument: authored('{DID}') });
      } else {
        attempt = api.updateDID({
          ...base,
          log: clean.log,
          updated: nextSecond(clean.log),
          didDocument: authored(clean.did),
        });
      }
      await expect(attempt).rejects.toThrow(SECRET_ERROR);
    });
  });
});

describe.each(ALGORITHMS)('ML-DSA verification methods through drivers (%s)', (algorithm) => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  test('did:webvh driver returns the key with the Multikey context', async () => {
    const { vm } = await newMldsaKey(algorithm);
    const log = await newLogKey();
    const { did, log: didLog } = await webvh.createDID({
      address: 'example.com',
      signer: log.signer,
      verifier: log.verifier,
      updateKeys: log.updateKeys,
      verificationMethods: [{ ...vm, purpose: 'assertionMethod' }],
    });
    const fragment = vm.publicKeyMultibase!.slice(-8);
    const fetchMock = createRoutedFetchMock({ 'did.jsonl': logToJsonlString(didLog) });
    const driver = createDidWebvhDriver({ verifier: log.verifier, fetch: fetchMock });

    const node = await driver.get({ url: `${did}#${fragment}` });
    expect(node).toEqual({
      '@context': 'https://w3id.org/security/multikey/v1',
      id: `${did}#${fragment}`,
      type: 'Multikey',
      controller: did,
      publicKeyMultibase: vm.publicKeyMultibase,
    });
  });

  test('did:vh driver returns the key with the Multikey context', async () => {
    const { vm } = await newMldsaKey(algorithm);
    const log = await newLogKey();
    const { did, log: didLog } = await vh.createDID({
      signer: log.signer,
      verifier: log.verifier,
      updateKeys: log.updateKeys,
      verificationMethods: [{ ...vm, purpose: 'assertionMethod' }],
    });
    const fragment = vm.publicKeyMultibase!.slice(-8);
    const driver = createDidVhDriver({
      loadLog: async (asked: { did: string }) => (asked.did === did ? { didLog } : undefined),
      verifier: log.verifier,
    });

    const node = await driver.get({ url: `${did}#${fragment}` });
    expect(node).toEqual({
      '@context': 'https://w3id.org/security/multikey/v1',
      id: `${did}#${fragment}`,
      type: 'Multikey',
      controller: did,
      publicKeyMultibase: vm.publicKeyMultibase,
    });
  });
});
