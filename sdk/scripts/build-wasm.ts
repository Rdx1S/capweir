// Builds the signer module of the compact signer from tools/slh-dsa (the slh-dsa-wasm crate) into wasm/.
// Needs Rust with the WebAssembly target: rustup target add wasm32-unknown-unknown
//
// Usage: npm run build:wasm   (the tests then check the module against the native signer's vectors)
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { copyFileSync, mkdirSync, readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const tools = fileURLToPath(new URL('../../tools/slh-dsa/', import.meta.url));
execFileSync('cargo', ['build', '-p', 'slh-dsa-wasm', '--target', 'wasm32-unknown-unknown', '--profile', 'wasm'], {
  cwd: tools,
  stdio: 'inherit',
});
const target = new URL('../wasm/slh-dsa-sha2-128-24.wasm', import.meta.url);
mkdirSync(new URL('.', target), { recursive: true });
copyFileSync(new URL('target/wasm32-unknown-unknown/wasm/slh_dsa_wasm.wasm', `file://${tools}`), target);
const bytes = readFileSync(target);
const rustc = execFileSync('rustc', ['--version'], { encoding: 'utf8' }).trim();
console.log(`${fileURLToPath(target)}: ${bytes.length} bytes, sha256 ${createHash('sha256').update(bytes).digest('hex')} (${rustc})`);
