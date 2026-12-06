// What the package's declarations promise, checked by the compiler in a project without Node's types. Each line
// marked as an expected error fails the check if it stops being one, as it would if the types of '@capweir/sdk'
// did not resolve.
import { type CompactPQSigner, createCompactPQSigner, pqOwnerDigest } from '@capweir/sdk';

const signer: CompactPQSigner = createCompactPQSigner({ workers: 2, wasm: '/signer.wasm', worker: new URL('https://example.org/worker.js') });
// @ts-expect-error a worker location is a URL or a string
createCompactPQSigner({ worker: 5 });
// @ts-expect-error signing needs the key's tree cache
void signer.sign('0x', '0x', {});

export const digest: `0x${string}` = pqOwnerDigest({
  chainId: 1,
  pqOwner: '0x0000000000000000000000000000000000000001',
  hash: `0x${'00'.repeat(32)}`,
});
