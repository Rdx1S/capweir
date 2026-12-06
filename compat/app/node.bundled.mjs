// The same for a bundle made for Node, where neither the worker nor the signer module is next to the SDK's code:
// the worker is a second entry point of the build, the module a file, and the signer is told where both are.
import { readFileSync } from 'node:fs';
import wasm from 'pq-vault-sdk/slh-dsa-sha2-128-24.wasm';
import { createCompactPQSigner } from 'pq-vault-sdk';

const key = JSON.parse(readFileSync(process.argv[2], 'utf8'));
const signer = createCompactPQSigner({
  wasm: new URL(wasm, import.meta.url),
  worker: new URL('./signer-worker.mjs', import.meta.url),
});
try {
  const signature = await signer.sign(key.secretKey, key.message, { cache: key.cache, deterministic: true });
  const valid = await signer.verify(key.publicKey, key.message, signature);
  console.log(JSON.stringify({ signature, valid, workers: signer.workers }));
} finally {
  signer.close();
}
