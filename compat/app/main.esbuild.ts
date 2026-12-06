// The page's entry for esbuild, which follows neither `new Worker(new URL(...))` nor `new URL(asset, ...)`: the
// worker is a second entry point of the build, the signer module a file, and the signer is told where both are.
import wasm from 'pq-vault-sdk/slh-dsa-sha2-128-24.wasm';
import { install } from './page.ts';

install({ wasm: new URL(wasm, import.meta.url), worker: new URL('./signer-worker.js', import.meta.url) });
