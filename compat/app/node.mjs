// Node with the package in node_modules: signs and verifies on worker threads, and prints what it got.
import { readFileSync } from 'node:fs';
import { createCompactPQSigner, generatePQKeyPair, pqOwnerDigest } from 'pq-vault-sdk';

const key = JSON.parse(readFileSync(process.argv[2], 'utf8'));
const signer = createCompactPQSigner();
try {
  const signature = await signer.sign(key.secretKey, key.message, { cache: key.cache, deterministic: true });
  const valid = await signer.verify(key.publicKey, key.message, signature);
  console.log(JSON.stringify({ signature, valid, workers: signer.workers, api: [typeof generatePQKeyPair, typeof pqOwnerDigest] }));
} finally {
  signer.close();
}
