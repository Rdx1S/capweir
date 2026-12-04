// The compact signer (SLH-DSA-SHA2-128-24 in WebAssembly workers) against the native signer's known-answer vectors
// in contracts/test/fixtures, in Node worker threads and in Chrome's Web Workers. Generating the fixture key takes
// about half a minute on a 10-core laptop; the whole file a little over a minute.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { after, before, describe, test } from 'node:test';
import { type Address, type Hex, concatHex, keccak256, size, slice, toBytes } from 'viem';
import {
  COMPACT_PQ_CACHE_BYTES,
  COMPACT_PQ_SIGNATURE_BYTES,
  type CompactPQKeyPair,
  createCompactPQSigner,
  pqOwnerDigest,
} from '../src/index.ts';
import { chromePath, openPage, serveSdk } from './browser.ts';

interface Fixture {
  vectors: { publicKey: Hex; message: Hex; signature: Hex; deterministic: boolean }[];
  pqOwner: { address: Address; chainId: number; publicKey: Hex; hash: Hex; signature: Hex };
}
const fixture: Fixture = JSON.parse(
  readFileSync(new URL('../../contracts/test/fixtures/slh-dsa-sha2-128-24.json', import.meta.url), 'utf8'),
);
/** The seeds of the fixture keys (scripts/gen-fixtures-128-24.ts). */
const seedFor = (i: number): Hex =>
  slice(concatHex([keccak256(toBytes(`fixture-128-24-seed-${i}-a`)), keccak256(toBytes(`fixture-128-24-seed-${i}-b`))]), 0, 48);
const flip = (hex: Hex, byte: number): Hex => {
  const bytes = toBytes(hex);
  bytes[byte] ^= 1;
  return `0x${Buffer.from(bytes).toString('hex')}`;
};
const ownerDigest = pqOwnerDigest({
  chainId: fixture.pqOwner.chainId,
  pqOwner: fixture.pqOwner.address,
  hash: fixture.pqOwner.hash,
});

describe('the compact signer', { timeout: 600_000 }, () => {
  const signer = createCompactPQSigner();
  const [deterministic, hedged] = fixture.vectors;
  let keys: CompactPQKeyPair;

  before(async () => {
    const started = performance.now();
    keys = await signer.generateKeyPair(seedFor(0));
    console.log(`# key generation on ${signer.workers} workers: ${((performance.now() - started) / 1000).toFixed(1)} s`);
  });
  after(() => signer.close());

  test('generates the fixture key and its tree cache', () => {
    assert.equal(keys.publicKey, deterministic.publicKey);
    assert.equal(keys.secretKey, concatHex([seedFor(0), slice(keys.publicKey, 16)]), 'seed || PK.root');
    assert.equal(size(keys.cache), COMPACT_PQ_CACHE_BYTES);
  });

  test('signs the native signer’s deterministic vector byte for byte', async () => {
    const started = performance.now();
    const signature = await signer.sign(keys.secretKey, deterministic.message, { cache: keys.cache, deterministic: true });
    console.log(`# signature on ${signer.workers} workers: ${((performance.now() - started) / 1000).toFixed(1)} s`);
    assert.equal(signature, deterministic.signature);
  });

  test('hedged signatures with redundant FORS trees verify, and progress reaches the end', async () => {
    const progress: [number, number][] = [];
    const started = performance.now();
    const signature = await signer.sign(keys.secretKey, hedged.message, {
      cache: keys.cache,
      redundant: true,
      onProgress: (done, total) => progress.push([done, total]),
    });
    console.log(`# redundant signature: ${((performance.now() - started) / 1000).toFixed(1)} s`);
    assert.equal(size(signature), COMPACT_PQ_SIGNATURE_BYTES);
    assert.notEqual(signature, hedged.signature, 'fresh randomness');
    assert.ok(await signer.verify(keys.publicKey, hedged.message, signature));
    assert.ok(await signer.verify(keys.publicKey, hedged.message, hedged.signature), 'the native hedged signature');
    assert.ok(!(await signer.verify(keys.publicKey, deterministic.message, signature)), 'another message');
    assert.ok(!(await signer.verify(keys.publicKey, hedged.message, flip(signature, 1000))), 'a flipped bit');
    assert.ok(!(await signer.verify(keys.publicKey, hedged.message, '0x1234')), 'a short signature');
    const total = 2 * 6 * 16 + 2;
    assert.deepEqual(progress.at(-1), [total, total]);
    assert.equal(progress.length, total);
    assert.ok(progress.every(([done], i) => done === i + 1));
  });

  test('refuses a corrupted or foreign tree cache before building any tree', async () => {
    const started = performance.now();
    await assert.rejects(
      signer.sign(keys.secretKey, deterministic.message, { cache: flip(keys.cache, 5000) }),
      /tree cache does not belong to this public key/,
    );
    await assert.rejects(
      signer.sign(flip(keys.secretKey, 63), deterministic.message, { cache: keys.cache }),
      /tree cache does not belong to this public key/,
      'a secret key whose PK.root is not its own',
    );
    assert.ok(performance.now() - started < 2000, 'refused at the plan, not after the trees');
    await assert.rejects(signer.sign(keys.secretKey, '0x1234', { cache: keys.cache }), /message: expected 32 bytes/);
    await assert.rejects(signer.sign('0x00', deterministic.message, { cache: keys.cache }), /secretKey: expected 64 bytes/);
    await assert.rejects(signer.sign(keys.secretKey, deterministic.message, { cache: '0x00' }), /cache: expected 16384/);
    await assert.rejects(signer.sign(keys.secretKey, 'hello' as Hex, { cache: keys.cache }), /expected 0x-prefixed hex/);
  });

  test('an abort drops the remaining work and the signer keeps working', async () => {
    const controller = new AbortController();
    const signing = signer.sign(keys.secretKey, deterministic.message, { cache: keys.cache, signal: controller.signal });
    setTimeout(() => controller.abort(new Error('changed my mind')), 300);
    const started = performance.now();
    await assert.rejects(signing, /changed my mind/);
    assert.ok(performance.now() - started < 2000, 'well before the signature would be done');
    await assert.rejects(
      signer.sign(keys.secretKey, deterministic.message, { cache: keys.cache, signal: AbortSignal.abort() }),
      /aborted/,
    );
    assert.ok(await signer.verify(keys.publicKey, deterministic.message, deterministic.signature));
  });

  test('close stops the workers: unfinished and later operations fail', async () => {
    const other = createCompactPQSigner({ workers: 2 });
    const pending = other.sign(keys.secretKey, deterministic.message, { cache: keys.cache });
    await new Promise((resolve) => setTimeout(resolve, 300));
    other.close();
    await assert.rejects(pending, /closed/);
    await assert.rejects(other.verify(keys.publicKey, deterministic.message, deterministic.signature), /closed/);
  });

  test('takes the module as bytes, compiled or by URL, and refuses one that is not the signer', async () => {
    const url = new URL('../wasm/slh-dsa-sha2-128-24.wasm', import.meta.url);
    const bytes = readFileSync(url);
    for (const wasm of [bytes, await WebAssembly.compile(bytes), url]) {
      const one = createCompactPQSigner({ workers: 1, wasm });
      try {
        assert.equal(one.workers, 1);
        assert.ok(await one.verify(keys.publicKey, deterministic.message, deterministic.signature));
      } finally {
        one.close();
      }
    }
    const empty = createCompactPQSigner({ workers: 2, wasm: new Uint8Array([0, 0x61, 0x73, 0x6d, 1, 0, 0, 0]) });
    await assert.rejects(empty.verify(keys.publicKey, deterministic.message, deterministic.signature), /did not start: .*interface/);
    empty.close();
    const missing = createCompactPQSigner({ workers: 1, wasm: new URL('file:///nonexistent/signer.wasm') });
    await assert.rejects(missing.verify(keys.publicKey, deterministic.message, deterministic.signature), /ENOENT/);
    missing.close();
  });

  describe('in Chrome, on Web Workers', { skip: chromePath ? false : 'no Chrome found (set CHROME_PATH)' }, () => {
    test('signs the PQOwner vector and rebuilds the tree cache, without cross-origin isolation', async () => {
      const page = `<!doctype html><meta charset="utf-8"><title>compact signer</title>
<script type="module">
import { createCompactPQSigner } from '/src/compact/index.ts';
window.check = async ({ secretKey, publicKey, cache, message }) => {
  const signer = createCompactPQSigner();
  try {
    let started = performance.now();
    const signature = await signer.sign(secretKey, message, { cache, deterministic: true });
    const signSeconds = (performance.now() - started) / 1000;
    started = performance.now();
    const rebuilt = await signer.buildCache(secretKey);
    const cacheSeconds = (performance.now() - started) / 1000;
    return {
      signature, signSeconds, cacheSeconds, rebuilt, workers: signer.workers,
      valid: await signer.verify(publicKey, message, signature),
      isolated: self.crossOriginIsolated, sharedMemory: typeof SharedArrayBuffer,
      agent: navigator.userAgent,
    };
  } finally {
    signer.close();
  }
};
window.loaded = true;
</script>`;
      const server = await serveSdk(page);
      const browser = await openPage(server.url);
      try {
        await browser.until('window.loaded === true');
        const args = { secretKey: keys.secretKey, publicKey: keys.publicKey, cache: keys.cache, message: ownerDigest };
        const result = await browser.evaluate<{
          signature: Hex;
          signSeconds: number;
          cacheSeconds: number;
          rebuilt: Hex;
          workers: number;
          valid: boolean;
          isolated: boolean;
          sharedMemory: string;
          agent: string;
        }>(`window.check(${JSON.stringify(args)})`);
        const chrome = /(?:HeadlessChrome|Chrome)\/([\d.]+)/.exec(result.agent)?.[1];
        console.log(
          `# Chrome ${chrome}, ${result.workers} Web Workers: signature ${result.signSeconds.toFixed(1)} s, tree cache ${result.cacheSeconds.toFixed(1)} s`,
        );
        assert.equal(result.signature, fixture.pqOwner.signature, 'the native signer’s PQOwner vector');
        assert.equal(result.rebuilt, keys.cache);
        assert.ok(result.valid);
        assert.equal(result.isolated, false);
        assert.equal(result.sharedMemory, 'undefined', 'no SharedArrayBuffer on this page, and none needed');
      } finally {
        await browser.close();
        await server.close();
      }
    });
  });
});
