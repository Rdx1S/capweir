// Known-answer vectors for SlhDsaSha2_128_24Verifier (NIST SP 800-230 draft, SLH-DSA-SHA2-128-24).
//
// noble-post-quantum supports only w = 16, so these vectors come from the Rust signer in tools/slh-dsa. The script
// first checks that signer against noble on SLH-DSA-SHA2-128s, both ways: same public keys, byte-identical
// deterministic signatures, and each side accepts the other's hedged signatures. The two parameter sets share
// every code path of the signer except their constants. The 128-24 vectors are signed through the keys' tree caches,
// and one of them again from scratch, which must give the same bytes.
//
// Usage: (cd ../tools/slh-dsa && cargo build --release) && npm run fixtures:128-24   (about 40 s on a laptop)
import { execFileSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { type Hex, concatHex, getAddress, keccak256, slice, toBytes } from 'viem';
import { pqOwnerDigest, verifyPQ } from '../src/pq.ts';

const SIGNER = fileURLToPath(new URL('../../tools/slh-dsa/target/release/slhdsa', import.meta.url));
if (!existsSync(SIGNER)) throw new Error('build the signer first: (cd tools/slh-dsa && cargo build --release)');

const slhdsa = (...args: string[]): string =>
  execFileSync(SIGNER, args, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'inherit'] }).trim();
const keygen = (set: string, seed: Hex, cache?: string): { publicKey: Hex; secretKey: Hex } =>
  JSON.parse(slhdsa('keygen', set, seed, 'json', ...(cache ? ['--cache', cache] : [])));
const seedFor = (tag: string, i: number): Hex =>
  slice(concatHex([keccak256(toBytes(`${tag}-${i}-a`)), keccak256(toBytes(`${tag}-${i}-b`))]), 0, 48);
const fail = (what: string): never => {
  throw new Error(what);
};

// 1. Cross-check on SLH-DSA-SHA2-128s against the noble vectors that the 128s verifier tests use.
const noble = JSON.parse(
  readFileSync(new URL('../../contracts/test/fixtures/slh-dsa-sha2-128s.json', import.meta.url), 'utf8'),
) as { generator: string; vectors: { publicKey: Hex; message: Hex; signature: Hex; deterministic: boolean }[] };
noble.vectors.forEach((v, i) => {
  const message = keccak256(toBytes(`fixture-message-${i}`));
  if (message !== v.message) fail(`128s vector ${i}: message derivation differs from gen-fixtures.ts`);
  const { publicKey, secretKey } = keygen('sha2-128s', seedFor('fixture-seed', i));
  if (publicKey !== v.publicKey) fail(`128s vector ${i}: public key differs from noble`);
  if (v.deterministic && slhdsa('sign', 'sha2-128s', secretKey, message, 'det') !== v.signature) {
    fail(`128s vector ${i}: deterministic signature differs from noble`);
  }
  if (slhdsa('verify', 'sha2-128s', publicKey, message, v.signature) !== 'true') fail(`128s vector ${i}: noble signature rejected`);
  const hedged = slhdsa('sign', 'sha2-128s', secretKey, message) as Hex;
  if (!verifyPQ(publicKey, message, hedged)) fail(`128s vector ${i}: noble rejects the Rust signature`);
});
console.log(`signer matches ${noble.generator} on SLH-DSA-SHA2-128s (${noble.vectors.length} vectors, both directions)`);

// 2. SLH-DSA-SHA2-128-24: two keys. Vectors 0 and 1 use the first key and 2 and 3 the second, one deterministic
//    and one hedged each. Twelve more deterministic vectors, alternating keys, take every written-out branch of the
//    verifier: the 22 levels of its XMSS tree turn on the bits of the leaf index, and its WOTS+ chains on digits.
const SET = 'sha2-128-24';
const VECTORS = 16;
const cacheDir = mkdtempSync(join(tmpdir(), 'slhdsa-'));
const caches = [0, 1].map((i) => join(cacheDir, `key-${i}.cache`));
const keys = [0, 1].map((i) => keygen(SET, seedFor('fixture-128-24-seed', i), caches[i]));
const vectors: { publicKey: Hex; message: Hex; signature: Hex; deterministic: boolean }[] = [];
for (let i = 0; i < VECTORS; i++) {
  const key = i < 4 ? i >> 1 : i % 2;
  const { publicKey, secretKey } = keys[key];
  const message = keccak256(toBytes(`fixture-128-24-message-${i}`));
  const deterministic = i >= 4 || i % 2 === 0;
  const mode = deterministic ? ['det'] : [];
  const signature = slhdsa('sign', SET, secretKey, message, ...mode, '--cache', caches[key]) as Hex;
  if (slhdsa('verify', SET, publicKey, message, signature) !== 'true') fail(`128-24 vector ${i} failed its self-check`);
  vectors.push({ publicKey, message, signature, deterministic });
}
if (slhdsa('sign', SET, keys[0].secretKey, vectors[0].message, 'det') !== vectors[0].signature) {
  fail('128-24 vector 0: signing without the tree cache gives different bytes');
}

// 3. A PQOwner signature: the test deploys PQOwner at this fixed address with key 0 on chain 31337.
const pqOwner = getAddress(slice(keccak256(toBytes('PQOwner.128-24.fixture')), 12));
const hash = keccak256(toBytes('fixture-128-24-owner-hash'));
const ownerMessage = pqOwnerDigest({ chainId: 31337, pqOwner, hash });
const ownerSignature = slhdsa('sign', SET, keys[0].secretKey, ownerMessage, 'det', '--cache', caches[0]) as Hex;
rmSync(cacheDir, { recursive: true, force: true });

const version = /^version = "(.+)"$/m.exec(
  readFileSync(new URL('../../tools/slh-dsa/Cargo.toml', import.meta.url), 'utf8'),
)?.[1];
const target = new URL('../../contracts/test/fixtures/slh-dsa-sha2-128-24.json', import.meta.url);
const fixture = {
  scheme: 'SLH-DSA-SHA2-128-24',
  generator: `tools/slh-dsa ${version}, checked against ${noble.generator} on SLH-DSA-SHA2-128s`,
  vectors,
  pqOwner: { address: pqOwner, chainId: 31337, publicKey: keys[0].publicKey, hash, signature: ownerSignature },
};
writeFileSync(target, `${JSON.stringify(fixture, null, 2)}\n`);
console.log(`wrote ${vectors.length} vectors and a PQOwner vector to ${target.pathname}`);
