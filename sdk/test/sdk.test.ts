import assert from 'node:assert/strict';
import { test } from 'node:test';
import { type Hex, concatHex, hexToBigInt, keccak256, numberToHex, size, slice, toBytes } from 'viem';
import {
  PQ_SIGNATURE_BYTES,
  generatePQKeyPair,
  initiateDigest,
  packSafeSignatures,
  pqOwnerDigest,
  recoverDigest,
  signPQ,
  verifyPQ,
} from '../src/index.ts';

const seed = slice(concatHex([keccak256(toBytes('sdk-test-a')), keccak256(toBytes('sdk-test-b'))]), 0, 48);
const keys = generatePQKeyPair(seed);
const message = keccak256(toBytes('hello'));

test('key generation is deterministic for a seed', () => {
  assert.deepEqual(generatePQKeyPair(seed), keys);
  assert.equal(size(keys.publicKey), 32);
  assert.equal(size(keys.secretKey), 64);
});

test('sign/verify round trip, deterministic and hedged', () => {
  const a = signPQ(keys.secretKey, message, { deterministic: true });
  const b = signPQ(keys.secretKey, message, { deterministic: true });
  const c = signPQ(keys.secretKey, message);
  assert.equal(size(a), PQ_SIGNATURE_BYTES);
  assert.equal(a, b);
  assert.notEqual(a, c);
  assert.ok(verifyPQ(keys.publicKey, message, a));
  assert.ok(verifyPQ(keys.publicKey, message, c));
  assert.ok(!verifyPQ(keys.publicKey, keccak256(toBytes('other')), a));
});

test('PQOwner digests are bound to chain and owner contract', () => {
  const owner = '0x1111111111111111111111111111111111111111';
  const d1 = pqOwnerDigest({ chainId: 1, pqOwner: owner, hash: message });
  assert.notEqual(d1, pqOwnerDigest({ chainId: 8453, pqOwner: owner, hash: message }));
  assert.notEqual(d1, pqOwnerDigest({ chainId: 1, pqOwner: '0x2222222222222222222222222222222222222222', hash: message }));
});

test('a recovery start and an escape-hatch start never share a digest', () => {
  // The backup key signs Recover(...), the PQ key Initiate(...): the same fields must not give the same message,
  // or one key's signature could be replayed as the other kind (Foundry checks both against the contract).
  const message = {
    chainId: 8453,
    module: '0x3333333333333333333333333333333333333333' as const,
    safe: '0x4444444444444444444444444444444444444444' as const,
    nonce: 0n,
    deadline: 1_800_000_000n,
  };
  assert.notEqual(recoverDigest(message), initiateDigest(message));
  assert.notEqual(recoverDigest(message), recoverDigest({ ...message, nonce: 1n }));
});

test('Safe signatures are sorted by owner with contract data appended', () => {
  const ecdsa = `0x${'ab'.repeat(65)}` as Hex;
  const contractData = `0x${'cd'.repeat(100)}` as Hex;
  const low = '0x0000000000000000000000000000000000000002';
  const high = '0xffffffffffffffffffffffffffffffffffffff01';
  const packed = packSafeSignatures([
    { signer: high, kind: 'ecdsa', data: ecdsa },
    { signer: low, kind: 'contract', data: contractData },
  ]);
  // static part: [contract entry for `low`][ecdsa for `high`], then length || data
  assert.equal(size(packed), 65 * 2 + 32 + 100);
  assert.equal(hexToBigInt(slice(packed, 0, 32)), hexToBigInt(low));
  assert.equal(hexToBigInt(slice(packed, 32, 64)), 130n); // offset of the dynamic part
  assert.equal(slice(packed, 64, 65), '0x00');
  assert.equal(slice(packed, 65, 130), ecdsa);
  assert.equal(slice(packed, 130, 162), numberToHex(100, { size: 32 }));
  assert.equal(slice(packed, 162), contractData);
  assert.throws(() => packSafeSignatures([{ signer: low, kind: 'ecdsa', data: '0x01' }]));
});

test('packs exactly the threshold, with the PQOwner among them', () => {
  const ecdsa = (byte: string) => `0x${byte.repeat(65)}` as Hex;
  const owners = [
    '0x0000000000000000000000000000000000000001',
    '0x0000000000000000000000000000000000000002',
    '0x0000000000000000000000000000000000000003',
  ] as const;
  const pqOwner = '0xffffffffffffffffffffffffffffffffffffff01' as const;
  const all = [
    ...owners.map((signer, i) => ({ signer, kind: 'ecdsa' as const, data: ecdsa(String(i + 1).repeat(2)) })),
    { signer: pqOwner, kind: 'contract' as const, data: `0x${'cd'.repeat(10)}` as Hex },
  ];
  // Everything packed: the Safe would check the three ECDSA entries and never reach the PQOwner's.
  assert.equal(size(packSafeSignatures(all)), 65 * 4 + 32 + 10);
  const packed = packSafeSignatures(all, { threshold: 3, required: pqOwner });
  assert.equal(size(packed), 65 * 3 + 32 + 10);
  assert.equal(slice(packed, 0, 65), ecdsa('11'));
  assert.equal(slice(packed, 65, 130), ecdsa('22'));
  assert.equal(hexToBigInt(slice(packed, 130, 162)), hexToBigInt(pqOwner));
  assert.equal(size(packSafeSignatures(all, { threshold: 2 })), 65 * 2, 'the two lowest owners');
  assert.throws(() => packSafeSignatures(all.slice(0, 3), { threshold: 3, required: pqOwner }), /no signature from the required signer/);
  assert.throws(() => packSafeSignatures(all, { threshold: 5 }), /cannot meet a threshold of 5/);
});
