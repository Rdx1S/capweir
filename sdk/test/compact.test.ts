// The compact signer (SLH-DSA-SHA2-128-24 in WebAssembly workers) against the native signer's known-answer vectors
// in contracts/test/fixtures, in Node worker threads and in Chrome's Web Workers. Generating the fixture key takes
// about half a minute on a 10-core laptop; the whole file a little over a minute.
import assert from 'node:assert/strict';
import { createHash, randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { relative } from 'node:path';
import { after, before, describe, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { type Address, type Hex, concatHex, keccak256, size, slice, toBytes } from 'viem';
import {
  COMPACT_PQ_CACHE_BYTES,
  COMPACT_PQ_SIGNATURE_BYTES,
  type CompactPQKeyPair,
  createCompactPQSigner,
  pqOwnerDigest,
} from '../src/index.ts';
import { SignerWasm } from '../src/compact/wasm.ts';
import { chromePath, openPage, scaledToCores, serveSdk } from './browser.ts';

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
const bytesOf = (hex: Hex) => Uint8Array.from(Buffer.from(hex.slice(2), 'hex'));
const ownerDigest = pqOwnerDigest({
  chainId: fixture.pqOwner.chainId,
  pqOwner: fixture.pqOwner.address,
  hash: fixture.pqOwner.hash,
});

describe('the compact signer', { timeout: scaledToCores(600_000) }, () => {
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

  test('starts its workers from the location it is given, however written, and from nowhere else', async () => {
    // As a URL, as its text, and as a file path from the working directory.
    const spellings = (url: URL) => [url, url.href, relative(process.cwd(), fileURLToPath(url))];
    for (const worker of spellings(new URL('../src/compact/worker.ts', import.meta.url))) {
      const one = createCompactPQSigner({ workers: 1, worker });
      try {
        assert.ok(await one.verify(keys.publicKey, deterministic.message, deterministic.signature), String(worker));
      } finally {
        one.close();
      }
    }
    // A location with no worker fails the operation: the signer does not fall back to its own.
    for (const worker of spellings(new URL('./no-such-worker.ts', import.meta.url))) {
      const missing = createCompactPQSigner({ workers: 2, worker });
      await assert.rejects(missing.verify(keys.publicKey, deterministic.message, deterministic.signature), /no-such-worker\.ts/, String(worker));
      missing.close();
    }
    // A script that is there but is not the worker: this one ends at once, and the operation with it.
    const other = createCompactPQSigner({ workers: 1, worker: new URL('../src/compact/wasm.ts', import.meta.url) });
    await assert.rejects(other.verify(keys.publicKey, deterministic.message, deterministic.signature), /a signer worker stopped/);
    other.close();
    for (const worker of [5, '', {}, null]) {
      assert.throws(() => createCompactPQSigner({ worker: worker as never }), /worker: expected a URL or a string that is not empty/);
    }
  });

  test('takes its options from the object it is given, not from what that object inherits', async () => {
    // What a prototype-pollution bug elsewhere on a page amounts to: options that nobody passed. `worker` names the
    // script that would be handed the secret key.
    const inherited = { workers: 0, wasm: 'file:///nonexistent/signer.wasm', worker: new URL('./no-such-worker.ts', import.meta.url) };
    const one = createCompactPQSigner(Object.create(inherited));
    try {
      assert.ok(one.workers >= 1);
      assert.ok(await one.verify(keys.publicKey, deterministic.message, deterministic.signature));
    } finally {
      one.close();
    }
  });

  test('refuses worker counts and inputs that are not what they claim', async () => {
    for (const workers of [0, -1, 1.5, Number.NaN, Number.POSITIVE_INFINITY]) {
      assert.throws(() => createCompactPQSigner({ workers }), RangeError, String(workers));
    }
    // From JavaScript, new Uint8Array(48) would be 48 zero bytes: a key anyone can derive.
    await assert.rejects(signer.generateKeyPair(48 as never), /seed: expected 0x-prefixed hex or a Uint8Array/);
    await assert.rejects(signer.generateKeyPair(new ArrayBuffer(48) as never), TypeError);
    await assert.rejects(signer.generateKeyPair({ length: 48 } as never), TypeError);
  });

  test('the module refuses forged parts, even with the plan’s tag', async () => {
    const wasm = await SignerWasm.instantiate(await WebAssembly.compile(readFileSync(new URL('../wasm/slh-dsa-sha2-128-24.wasm', import.meta.url))));
    const [sk, msg, cache] = [bytesOf(keys.secretKey), bytesOf(deterministic.message), bytesOf(keys.cache)];
    const plan = wasm.plan(sk, msg, null, cache, 4);
    const view = new DataView(plan.buffer, plan.byteOffset);
    const leaves = Array.from({ length: 6 }, (_, tree) => view.getUint32(72 + 4 * tree, true));
    // 96 FORS parts in the right format, random roots and paths: once accepted, as long as R matched.
    const forge = (tag: Uint8Array) => {
      const parts: Uint8Array[] = [];
      for (let task = 0; task < 96; task++) {
        const [tree, sub] = [task >> 4, task & 15];
        const holds = leaves[tree] >> 20 === sub;
        const part = new Uint8Array(4 + 16 + 16 + 16 + (holds ? 20 * 16 : 0));
        const fields = new DataView(part.buffer);
        part.set(new TextEncoder().encode('FRS2'));
        part.set(tag, 4);
        [tree, sub, 4, holds ? 20 : 0].forEach((value, i) => fields.setUint32(20 + 4 * i, value, true));
        part.set(randomBytes(part.length - 36), 36);
        parts.push(part);
      }
      return Buffer.concat(parts);
    };
    const tag = createHash('sha256').update(plan).digest().subarray(0, 16);
    assert.throws(() => wasm.finish(sk, msg, null, cache, forge(randomBytes(16)), 4, false), /built from another plan/);
    assert.throws(() => wasm.finish(sk, msg, null, cache, forge(tag), 4, false), /does not lead from the revealed leaf/);
  });

  test('the module answers malformed input with errors, never a trap', async () => {
    const wasm = await SignerWasm.instantiate(await WebAssembly.compile(readFileSync(new URL('../wasm/slh-dsa-sha2-128-24.wasm', import.meta.url))));
    const noise = () => randomBytes(Math.floor(Math.random() * 400));
    const calls: (() => unknown)[] = [
      () => wasm.forsPart(noise(), Math.floor(Math.random() * 2 ** 32)),
      () => wasm.xmssPart(noise()),
      () => wasm.finish(noise(), noise(), noise(), noise(), noise(), Math.floor(Math.random() * 300), Math.random() < 0.5),
      () => wasm.cacheNodes(noise(), noise(), Math.floor(Math.random() * 2 ** 32), Math.floor(Math.random() * 2 ** 32)),
      () => wasm.keygenFinish(noise(), noise()),
      () => wasm.cacheFinish(noise(), noise()),
      () => wasm.checkCache(noise(), noise()),
      () => wasm.plan(noise(), noise(), noise(), noise(), Math.floor(Math.random() * 2 ** 32)),
    ];
    for (let i = 0; i < 2000; i++) {
      try {
        calls[i % calls.length]();
      } catch (err) {
        assert.ok(!(err instanceof WebAssembly.RuntimeError), `call ${i % calls.length} trapped: ${err}`);
      }
    }
    assert.ok(!wasm.verify(bytesOf(keys.publicKey), bytesOf(deterministic.message), randomBytes(3856)));
  });

  test('rebuilds the tree cache of a secret key', async () => {
    assert.equal(await signer.buildCache(keys.secretKey), keys.cache);
  });

  describe('in Chrome, on Web Workers', { skip: chromePath ? false : 'no Chrome found (set CHROME_PATH)' }, () => {
    const page = `<!doctype html><meta charset="utf-8"><title>compact signer</title>
<script type="module">
import { createCompactPQSigner } from '/src/compact/index.ts';
const seconds = (since) => (performance.now() - since) / 1000;
window.check = async ({ secretKey, publicKey, cache, message }) => {
  const signer = createCompactPQSigner();
  try {
    const started = performance.now();
    const signature = await signer.sign(secretKey, message, { cache, deterministic: true });
    return {
      signature, signSeconds: seconds(started), workers: signer.workers,
      valid: await signer.verify(publicKey, message, signature),
      isolated: self.crossOriginIsolated, sharedMemory: typeof SharedArrayBuffer, agent: navigator.userAgent,
    };
  } finally {
    signer.close();
  }
};
// The worker option: what each location gives, 'true' for a signature that verifies.
window.checkWorkers = async ({ publicKey, message, signature }, locations) => {
  const outcomes = [];
  for (const worker of [...locations, ...locations.map((path) => new URL(path, location.href))]) {
    const signer = createCompactPQSigner({ workers: 1, worker });
    try {
      outcomes.push(String(await signer.verify(publicKey, message, signature)));
    } catch (err) {
      outcomes.push('error: ' + err.message);
    } finally {
      signer.close();
    }
  }
  return outcomes;
};
window.loaded = true;
</script>`;
    let server: Awaited<ReturnType<typeof serveSdk>>;
    let browser: Awaited<ReturnType<typeof openPage>>;
    before(async () => {
      server = await serveSdk(page);
      browser = await openPage(server.url);
      await browser.until('window.loaded === true');
    });
    after(async () => {
      // The server closes even if Chrome does not, or its open connections keep the test process alive.
      try {
        await browser?.close();
      } finally {
        await server?.close();
      }
    });

    test('signs the PQOwner vector without cross-origin isolation', async () => {
      const args = { secretKey: keys.secretKey, publicKey: keys.publicKey, cache: keys.cache, message: ownerDigest };
      const result = await browser.evaluate<{
        signature: Hex;
        signSeconds: number;
        workers: number;
        valid: boolean;
        isolated: boolean;
        sharedMemory: string;
        agent: string;
      }>(`window.check(${JSON.stringify(args)})`);
      const chrome = /(?:HeadlessChrome|Chrome)\/([\d.]+)/.exec(result.agent)?.[1];
      console.log(`# Chrome ${chrome}, ${result.workers} Web Workers: signature ${result.signSeconds.toFixed(1)} s`);
      assert.equal(result.signature, fixture.pqOwner.signature, 'the native signer’s PQOwner vector');
      assert.ok(result.valid);
      assert.equal(result.isolated, false);
      assert.equal(result.sharedMemory, 'undefined', 'no SharedArrayBuffer on this page, and none needed');
    });

    test('starts its workers from the location it is given, as text or as a URL, and from nowhere else', async () => {
      const vector = { publicKey: keys.publicKey, message: deterministic.message, signature: deterministic.signature };
      const locations = ['/src/compact/worker.ts', '/src/compact/no-such-worker.ts'];
      const outcomes = await browser.evaluate<string[]>(`window.checkWorkers(${JSON.stringify(vector)}, ${JSON.stringify(locations)})`);
      const noWorker = /^error: a signer worker failed to load from http:\/\/localhost:\d+\/src\/compact\/no-such-worker\.ts$/;
      assert.equal(outcomes.length, 4);
      for (const [i, outcome] of outcomes.entries()) {
        if (i % 2 === 0) assert.equal(outcome, 'true');
        else assert.match(outcome, noWorker);
      }
    });
  });
});
