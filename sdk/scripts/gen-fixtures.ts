// Generates known-answer vectors for the Solidity verifier tests from the noble FIPS 205 implementation.
// Usage: npm run fixtures
import { readFileSync, writeFileSync } from 'node:fs';
import { type Hex, concatHex, keccak256, slice, toBytes } from 'viem';
import { PQ_SCHEME, generatePQKeyPair, signPQ, verifyPQ } from '../src/pq.ts';

const nobleVersion: string = JSON.parse(
  readFileSync(new URL('../node_modules/@noble/post-quantum/package.json', import.meta.url), 'utf8'),
).version;

const vectors: { publicKey: Hex; message: Hex; signature: Hex; deterministic: boolean }[] = [];
for (let i = 0; i < 4; i++) {
  const seed = slice(concatHex([keccak256(toBytes(`fixture-seed-${i}-a`)), keccak256(toBytes(`fixture-seed-${i}-b`))]), 0, 48);
  const { publicKey, secretKey } = generatePQKeyPair(seed);
  const message = keccak256(toBytes(`fixture-message-${i}`));
  const deterministic = i % 2 === 0;
  const signature = signPQ(secretKey, message, { deterministic });
  if (!verifyPQ(publicKey, message, signature)) throw new Error(`vector ${i} failed its self-check`);
  vectors.push({ publicKey, message, signature, deterministic });
}

const target = new URL('../../contracts/test/fixtures/slh-dsa-sha2-128s.json', import.meta.url);
writeFileSync(target, `${JSON.stringify({ scheme: PQ_SCHEME, generator: `@noble/post-quantum ${nobleVersion}`, vectors }, null, 2)}\n`);
console.log(`wrote ${vectors.length} vectors to ${target.pathname}`);
