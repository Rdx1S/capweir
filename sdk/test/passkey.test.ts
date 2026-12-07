// The passkey root key: its derivation, pinned, and its handling of what authenticators and browsers return, against
// a scripted authenticator in Node; then the real thing in Chrome, with a virtual authenticator that supports PRF.
import assert from 'node:assert/strict';
import { createHash, hkdfSync } from 'node:crypto';
import { after, before, beforeEach, describe, test } from 'node:test';
import { runInNewContext } from 'node:vm';
import { type Hex, keccak256, size, toBytes } from 'viem';
import { COMPACT_PQ_CACHE_BYTES, type CompactPQSigner, createCompactPQSigner } from '../src/index.ts';
import {
  type PasskeyError,
  type PasskeyRootKey,
  createPasskeyRootKey,
  passkeySeed,
  passkeySeedFromPrf,
  recoverPasskeyRootKey,
  registerPasskey,
  unlockPasskeyRootKey,
} from '../src/passkey.ts';
import { chromePath, openPage, scaledToCores, serveSdk } from './browser.ts';

const RP = 'vault.example';
const UP = 0x01;
const UV = 0x04;
const BE = 0x08;
const hex = (bytes: Uint8Array): Hex => `0x${Buffer.from(bytes).toString('hex')}`;
const bytes = (length: number, from = 0) => Uint8Array.from({ length }, (_, i) => (from + i) & 0xff);
const authenticatorData = (flags: number) => {
  const data = new Uint8Array(37);
  data[32] = flags;
  return data.buffer;
};

interface Passkey {
  id: Uint8Array;
  prf: Uint8Array;
}

/** A scripted authenticator behind navigator.credentials and PublicKeyCredential's static methods. */
class Authenticator {
  passkeys: Passkey[] = [];
  flags = UP | UV;
  prfEnabled: boolean | undefined = true;
  capabilities: Record<string, boolean> = {};
  /** What the assertion returns as the PRF output, by default the passkey's own as an ArrayBuffer. */
  first: (passkey: Passkey) => unknown = (passkey) => passkey.prf.slice().buffer;
  noPrf = false;
  failGet: Error | undefined;
  creates = 0;
  gets: CredentialRequestOptions[] = [];
  forgotten: { rpId: string; credentialId: string }[] = [];

  install() {
    const authenticator = this;
    Object.defineProperty(globalThis.navigator, 'credentials', {
      configurable: true,
      value: {
        async create(options: CredentialCreationOptions) {
          authenticator.creates++;
          assert.equal(options.publicKey?.rp.id, RP);
          assert.equal(options.publicKey?.authenticatorSelection?.userVerification, 'required');
          const passkey = { id: bytes(16, 0x40 + authenticator.passkeys.length), prf: bytes(32, 0x80 + authenticator.passkeys.length) };
          authenticator.passkeys.push(passkey);
          return {
            rawId: passkey.id.slice().buffer,
            response: { getAuthenticatorData: () => authenticatorData(authenticator.flags) },
            getClientExtensionResults: () => ({ prf: { enabled: authenticator.prfEnabled } }),
          };
        },
        async get(options: CredentialRequestOptions) {
          authenticator.gets.push(options);
          if (authenticator.failGet) throw authenticator.failGet;
          const request = options.publicKey!;
          assert.equal(request.rpId, RP);
          assert.equal(request.userVerification, 'required');
          const input = (request.extensions as { prf: { eval: { first: Uint8Array } } }).prf.eval.first;
          assert.equal(new TextDecoder().decode(input), 'pq-vault root key v1');
          const allowed = request.allowCredentials ?? [];
          const passkey =
            allowed.length === 0
              ? authenticator.passkeys[0]
              : authenticator.passkeys.find((p) => allowed.some((c) => hex(new Uint8Array(c.id as ArrayBuffer)) === hex(p.id)));
          if (!passkey) throw new DOMException('no such passkey', 'NotAllowedError');
          return {
            rawId: passkey.id.slice().buffer,
            response: { authenticatorData: authenticatorData(authenticator.flags) },
            getClientExtensionResults: () => (authenticator.noPrf ? {} : { prf: { results: { first: authenticator.first(passkey) } } }),
          };
        },
      },
    });
    (globalThis as { PublicKeyCredential?: unknown }).PublicKeyCredential = {
      getClientCapabilities: async () => authenticator.capabilities,
      signalUnknownCredential: async (options: { rpId: string; credentialId: string }) => {
        authenticator.forgotten.push(options);
      },
    };
  }
}

/** A stand-in for the WebAssembly signer: the public key is PK.seed and a hash of the seed, as the real one is PK.seed || PK.root. */
const fakeSigner = {
  async generateKeyPair(seed: Uint8Array) {
    const root = createHash('sha256').update(seed).digest().subarray(0, 16);
    return { publicKey: hex(new Uint8Array([...seed.subarray(32, 48), ...root])), secretKey: '0x', cache: '0xcafe' };
  },
} as unknown as CompactPQSigner;

const expectedSeed = (prf: Uint8Array) =>
  new Uint8Array(hkdfSync('sha256', prf, 'pq-vault/passkey', 'pq-vault/slh-dsa-sha2-128-24/seed/v1', 48));
const rejectsWith = async (promise: Promise<unknown>, message: RegExp | string) => {
  const err = await promise.then(
    () => assert.fail('expected a refusal'),
    (e: unknown) => e as PasskeyError,
  );
  if (typeof message === 'string') assert.equal(err.message, message);
  else assert.match(err.message, message);
  return err;
};

describe('the passkey root key', () => {
  let authenticator: Authenticator;
  beforeEach(() => {
    authenticator = new Authenticator();
    authenticator.install();
  });

  test('derives the seed from the PRF output as documented', async () => {
    const seed = await passkeySeedFromPrf(bytes(32));
    assert.equal(
      hex(seed),
      '0x28781c6027f3685a1a0635e25fe48d3c7819098a7c3673472bf23f5f56c235b3eb40dd7567a1a37a0d0f1f422b92c489',
      'renaming an input changes every user’s key',
    );
    assert.deepEqual(seed, expectedSeed(bytes(32)));
    const salt = createHash('sha256').update(Buffer.concat([Buffer.from('WebAuthn PRF\0'), Buffer.from('pq-vault root key v1')]));
    assert.match(salt.digest('hex'), /^5ddf75fc.*9b9e13$/, 'the CTAP2 hmac-secret salt the header gives');
    await assert.rejects(passkeySeedFromPrf(bytes(31)), RangeError);
  });

  test('refuses a PRF output that is not 32 bytes, from whatever realm it comes', async () => {
    const id = await registerPasskey({ rpId: RP, rpName: 'Vault', userName: 'Root key' });
    const right = expectedSeed(authenticator.passkeys[0].prf);
    const foreign = (length: number) => {
      const buffer = runInNewContext(`new ArrayBuffer(${length})`) as ArrayBuffer;
      new Uint8Array(buffer).set(authenticator.passkeys[0].prf.subarray(0, length));
      return buffer;
    };
    const malformed: [string, unknown][] = [
      ['a base64url string', Buffer.from(authenticator.passkeys[0].prf).toString('base64url')],
      ['an empty buffer', new ArrayBuffer(0)],
      ['16 bytes', authenticator.passkeys[0].prf.slice(0, 16).buffer],
      ['16 bytes from an iframe', foreign(16)],
      ['a plain object', { byteLength: 32 }],
      ['an object that calls itself an ArrayBuffer', { [Symbol.toStringTag]: 'ArrayBuffer', byteLength: 32, length: 32 }],
      ['a SharedArrayBuffer', new SharedArrayBuffer(32)],
      ['32 zero bytes', new ArrayBuffer(32)],
      ['null', null],
    ];
    for (const [label, value] of malformed) {
      authenticator.first = () => value;
      await rejectsWith(passkeySeed(id, { rpId: RP }), /malformed PRF output|all-zero PRF output|returned no PRF output/).catch((err) =>
        assert.fail(`${label}: ${err}`),
      );
    }
    const wellFormed: [string, unknown][] = [
      ['an ArrayBuffer from an iframe', foreign(32)],
      ['a view into a larger buffer', new Uint8Array([9, ...authenticator.passkeys[0].prf, 9]).subarray(1, 33)],
      ['a DataView', new DataView(authenticator.passkeys[0].prf.slice().buffer)],
    ];
    for (const [label, value] of wellFormed) {
      authenticator.first = () => value;
      assert.deepEqual(await passkeySeed(id, { rpId: RP }), right, label);
    }
  });

  test('refuses an assertion without user verification, and wipes the PRF output it refuses', async () => {
    const id = await registerPasskey({ rpId: RP, rpName: 'Vault', userName: 'Root key' });
    let returned = new ArrayBuffer(0);
    authenticator.first = (passkey) => (returned = passkey.prf.slice().buffer);
    authenticator.flags = UP;
    await rejectsWith(passkeySeed(id, { rpId: RP }), 'the passkey did not verify the user');
    assert.ok(new Uint8Array(returned).every((byte) => byte === 0), 'wiped');
    authenticator.flags = UP | UV;
    authenticator.first = (passkey) => (returned = passkey.prf.slice(0, 16).buffer);
    await rejectsWith(passkeySeed(id, { rpId: RP }), /malformed PRF output/);
    assert.ok(new Uint8Array(returned).every((byte) => byte === 0), 'wiped, though too short');
    authenticator.first = (passkey) => (returned = passkey.prf.slice().buffer);
    await passkeySeed(id, { rpId: RP });
    assert.ok(new Uint8Array(returned).every((byte) => byte === 0), 'wiped after use');
  });

  test('keeps the passkey when key generation fails, and refuses a key the passkey does not hold', async () => {
    const options = { rpId: RP, rpName: 'Vault', userName: 'Root key' };
    const failing = { generateKeyPair: async () => Promise.reject(new Error('a worker crashed')) } as unknown as CompactPQSigner;
    const crashed = await rejectsWith(createPasskeyRootKey(failing, options), 'the root key was not generated: a worker crashed');
    assert.equal(crashed.credentialId, hex(authenticator.passkeys[0].id), 'kept, for a retry');
    assert.equal(authenticator.forgotten.length, 0);

    const wrong = {
      generateKeyPair: async () => ({ publicKey: hex(bytes(32, 1)), secretKey: '0x', cache: '0xcafe' }),
    } as unknown as CompactPQSigner;
    await rejectsWith(createPasskeyRootKey(wrong, { ...options, credentialId: crashed.credentialId }), /a key this passkey does not hold/);
    const malformed = {
      generateKeyPair: async () => ({ publicKey: '0x1234', secretKey: '0x', cache: '0xcafe' }),
    } as unknown as CompactPQSigner;
    const named = await rejectsWith(createPasskeyRootKey(malformed, options), /a key this passkey does not hold/);
    assert.equal(named.credentialId, hex(authenticator.passkeys.at(-1)!.id), 'the passkey it made is named on the error');

    const chatty = {
      async generateKeyPair(seed: Uint8Array, { onProgress }: { onProgress?: (done: number, total: number) => void } = {}) {
        onProgress?.(1, 2);
        return fakeSigner.generateKeyPair(seed);
      },
    } as unknown as CompactPQSigner;
    const key = await createPasskeyRootKey(chatty, {
      ...options,
      credentialId: crashed.credentialId,
      onProgress: () => {
        throw new Error('the progress bar broke');
      },
    });
    assert.equal(key.credentialId, crashed.credentialId, 'a failing progress callback does not stop key generation');
  });

  test('registers only passkeys that can hold the key, and asks the provider to drop the others', async () => {
    const options = { rpId: RP, rpName: 'Vault', userName: 'Root key' };
    authenticator.capabilities = { 'extension:prf': false };
    await rejectsWith(registerPasskey(options), /browser does not support the PRF extension/);
    assert.equal(authenticator.creates, 0, 'nothing is created');
    authenticator.capabilities = {};

    authenticator.prfEnabled = false;
    await rejectsWith(registerPasskey(options), /authenticator does not support the PRF extension/);
    assert.deepEqual(authenticator.forgotten.pop(), { rpId: RP, credentialId: Buffer.from(authenticator.passkeys[0].id).toString('base64url') });
    authenticator.prfEnabled = undefined; // not reported: the first unlock tells

    authenticator.flags = UP;
    await rejectsWith(registerPasskey(options), 'the authenticator did not verify the user');
    assert.equal(authenticator.forgotten.length, 1);
    authenticator.forgotten = [];

    authenticator.flags = UP | UV | BE;
    await rejectsWith(registerPasskey({ ...options, deviceBound: true }), /can be synced to other devices/);
    assert.equal(authenticator.forgotten.length, 1);
    assert.equal(await registerPasskey(options), hex(authenticator.passkeys.at(-1)!.id), 'a synced passkey, when allowed');
  });

  test('a root key from a new passkey: public values only, and what is left when the second prompt fails', async () => {
    const options = { rpId: RP, rpName: 'Vault', userName: 'Root key' };
    authenticator.flags = UP | UV | BE;
    const key = await createPasskeyRootKey(fakeSigner, options);
    const seed = expectedSeed(authenticator.passkeys[0].prf);
    assert.deepEqual(Object.keys(key).sort(), ['backupEligible', 'cache', 'credentialId', 'publicKey', 'rpId']);
    assert.equal(key.credentialId, hex(authenticator.passkeys[0].id));
    assert.equal(key.publicKey.slice(0, 34), hex(seed.subarray(32, 48)));
    assert.equal(key.backupEligible, true);
    assert.equal(authenticator.gets.length, 1);

    authenticator.failGet = new DOMException('the user cancelled', 'NotAllowedError');
    const cancelled = await rejectsWith(createPasskeyRootKey(fakeSigner, options), /the passkey was not used: the user cancelled/);
    assert.equal(cancelled.credentialId, hex(authenticator.passkeys[1].id), 'kept, for a retry on the next click');
    assert.equal(authenticator.forgotten.length, 0);
    authenticator.failGet = undefined;
    const retried = await createPasskeyRootKey(fakeSigner, { ...options, credentialId: cancelled.credentialId });
    assert.equal(retried.credentialId, cancelled.credentialId);
    assert.equal(authenticator.creates, 2, 'the retry makes no new passkey');

    authenticator.noPrf = true;
    const unsupported = await rejectsWith(createPasskeyRootKey(fakeSigner, options), /returned no PRF output/);
    assert.equal(unsupported.unsupported, true);
    assert.equal(authenticator.forgotten.length, 1, 'the passkey it made is dropped');
    await rejectsWith(createPasskeyRootKey(fakeSigner, { ...options, credentialId: key.credentialId }), /returned no PRF output/);
    assert.equal(authenticator.forgotten.length, 1, 'a passkey it did not make is left alone');
  });

  test('unlocks only with the passkey that holds the key, and checks the key before prompting', async () => {
    const options = { rpId: RP, rpName: 'Vault', userName: 'Root key' };
    const key = await createPasskeyRootKey(fakeSigner, options);
    const secretKey = await unlockPasskeyRootKey(key);
    const seed = expectedSeed(authenticator.passkeys[0].prf);
    assert.deepEqual(secretKey.subarray(0, 48), seed);
    assert.equal(hex(secretKey.subarray(48)), `0x${key.publicKey.slice(34)}`, 'seed || PK.root');

    const other = await registerPasskey(options);
    await rejectsWith(unlockPasskeyRootKey({ ...key, credentialId: other }), 'this passkey does not hold this root key');
    const asked = authenticator.gets.length;
    await assert.rejects(unlockPasskeyRootKey({ ...key, publicKey: '0x1234' }), RangeError);
    await assert.rejects(unlockPasskeyRootKey({ ...key, publicKey: 'nonsense' as Hex }), TypeError);
    assert.equal(authenticator.gets.length, asked, 'no prompt for a key that cannot be right');
  });

  test('recovers a root key from its public key alone', async () => {
    const options = { rpId: RP, rpName: 'Vault', userName: 'Root key' };
    const key = await createPasskeyRootKey(fakeSigner, options);
    const recovered = await recoverPasskeyRootKey(fakeSigner, { rpId: RP, publicKey: key.publicKey });
    assert.deepEqual(recovered, key);
    assert.deepEqual(authenticator.gets.at(-1)?.publicKey?.allowCredentials, [], 'the user picks the passkey');

    const unrelated = (await fakeSigner.generateKeyPair(bytes(48, 7))).publicKey;
    await rejectsWith(recoverPasskeyRootKey(fakeSigner, { rpId: RP, publicKey: unrelated }), 'this passkey does not hold this root key');
    const sameSeedOtherRoot = `${key.publicKey.slice(0, 34)}${'00'.repeat(16)}` as Hex;
    await rejectsWith(
      recoverPasskeyRootKey(fakeSigner, { rpId: RP, publicKey: sameSeedOtherRoot }),
      'this passkey does not hold this root key',
    );
  });
});

describe('the passkey root key in Chrome', { skip: chromePath ? false : 'no Chrome found (set CHROME_PATH)', timeout: scaledToCores(300_000) }, () => {
  const page = `<!doctype html><meta charset="utf-8"><title>passkey root key</title>
<script type="module">
import { createCompactPQSigner } from '/src/compact/index.ts';
import { createPasskeyRootKey, recoverPasskeyRootKey, registerPasskey, unlockPasskeyRootKey } from '/src/passkey.ts';
const seconds = (since) => (performance.now() - since) / 1000;
const failure = (promise) => promise.then(() => 'succeeded', (err) => err.message);
const options = { rpName: 'Vault tests', userName: 'Treasury root key' };
window.passkey = async (message) => {
  const signer = createCompactPQSigner();
  try {
    let started = performance.now();
    const key = await createPasskeyRootKey(signer, options);
    const createSeconds = seconds(started);
    started = performance.now();
    const secretKey = await unlockPasskeyRootKey(key);
    const signature = await signer.sign(secretKey, message, { cache: key.cache });
    const signSeconds = seconds(started);
    const again = await unlockPasskeyRootKey(key);
    const same = again.every((byte, i) => byte === secretKey[i]);
    secretKey.fill(0);
    again.fill(0);
    started = performance.now();
    const recovered = await recoverPasskeyRootKey(signer, { publicKey: key.publicKey });
    const recoverSeconds = seconds(started);
    const other = await registerPasskey({ ...options, userName: 'Another key' });
    const refused = await failure(unlockPasskeyRootKey({ ...key, credentialId: other }));
    return {
      key, recovered, signature, createSeconds, signSeconds, recoverSeconds, same, refused,
      valid: await signer.verify(key.publicKey, message, signature),
    };
  } finally {
    signer.close();
  }
};
window.refusals = async () => ({
  synced: await failure(registerPasskey({ ...options, deviceBound: true })),
});
window.withoutPrf = async () => {
  const signer = createCompactPQSigner();
  try {
    return await failure(createPasskeyRootKey(signer, options));
  } finally {
    signer.close();
  }
};
window.loaded = true;
</script>`;
  const authenticatorOptions = {
    protocol: 'ctap2',
    ctap2Version: 'ctap2_1',
    transport: 'internal',
    hasResidentKey: true,
    hasUserVerification: true,
    isUserVerified: true,
    automaticPresenceSimulation: true,
    hasPrf: true,
  };
  let server: Awaited<ReturnType<typeof serveSdk>>;
  let browser: Awaited<ReturnType<typeof openPage>>;
  let authenticatorId: string | undefined;
  const useAuthenticator = async (options: object) => {
    if (authenticatorId) await browser.send('WebAuthn.removeVirtualAuthenticator', { authenticatorId });
    ({ authenticatorId } = await browser.send('WebAuthn.addVirtualAuthenticator', { options: { ...authenticatorOptions, ...options } }));
  };
  const credentials = async () => (await browser.send('WebAuthn.getCredentials', { authenticatorId })).credentials as unknown[];
  before(async () => {
    server = await serveSdk(page);
    browser = await openPage(server.url);
    await browser.until('window.loaded === true');
    await browser.send('WebAuthn.enable', { enableUI: false });
  });
  after(async () => {
    // The server closes even if Chrome does not, or its open connections keep the test process alive.
    try {
      await browser?.close();
    } finally {
      await server?.close();
    }
  });

  test('keeps a root key in a passkey: derived through PRF, never stored, recovered from the public key', async () => {
    await useAuthenticator({});
    const signer = createCompactPQSigner({ workers: 1 });
    after(() => signer.close());
    const message = keccak256(toBytes('pay the auditors'));
    const result = await browser.evaluate<{
      key: PasskeyRootKey;
      recovered: PasskeyRootKey;
      signature: Hex;
      createSeconds: number;
      signSeconds: number;
      recoverSeconds: number;
      same: boolean;
      refused: string;
      valid: boolean;
    }>(`window.passkey(${JSON.stringify(message)})`);
    console.log(
      `# passkey root key: created in ${result.createSeconds.toFixed(1)} s, unlocked and signed in ${result.signSeconds.toFixed(1)} s, recovered in ${result.recoverSeconds.toFixed(1)} s`,
    );
    assert.equal(result.key.rpId, 'localhost');
    assert.equal(size(result.key.publicKey), 32);
    assert.equal(size(result.key.cache), COMPACT_PQ_CACHE_BYTES);
    assert.deepEqual(Object.keys(result.key).sort(), ['backupEligible', 'cache', 'credentialId', 'publicKey', 'rpId'], 'nothing secret is kept');
    assert.equal(result.key.backupEligible, false, 'the virtual authenticator keeps its passkeys');
    assert.ok(result.valid, 'the passkey key signs');
    assert.ok(result.same, 'the passkey derives the same key every time');
    assert.deepEqual(result.recovered, result.key, 'the same root key, credential id and tree cache');
    assert.equal(result.refused, 'this passkey does not hold this root key');
    // The signature verifies in Node too, against the public key the page kept.
    assert.ok(await signer.verify(result.key.publicKey, message, result.signature));
  });

  test('refuses a synced passkey for a device-bound root key, and a passkey without PRF', async () => {
    await useAuthenticator({ defaultBackupEligibility: true, defaultBackupState: true });
    const { synced } = await browser.evaluate<{ synced: string }>('window.refusals()');
    assert.match(synced, /can be synced to other devices/);

    await useAuthenticator({ hasPrf: false });
    assert.match(await browser.evaluate<string>('window.withoutPrf()'), /does not support the PRF extension|returned no PRF output/);
    console.log(`# passkeys left on the authenticator without PRF: ${(await credentials()).length}`);
  });
});
