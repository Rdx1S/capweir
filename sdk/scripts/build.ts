// Builds the package that `npm pack` ships: JavaScript and declarations in dist/, from src/. Node runs TypeScript
// only outside node_modules, and a bundler should not need a TypeScript setting for a dependency; development and
// the tests run src/ as it is. compat/ tests the packed package in Node, under bundlers and in browsers.
//
// Usage: npm run build
import { execFileSync } from 'node:child_process';
import { readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const sdk = new URL('../', import.meta.url);
const dist = new URL('dist/', sdk);
// Nothing is left of an earlier build, and the compiler writes nothing when it finds an error (noEmitOnError): a
// build that fails leaves no dist/ to pack by mistake.
rmSync(dist, { recursive: true, force: true });
const compiler = fileURLToPath(new URL('node_modules/typescript/bin/tsc', sdk));
execFileSync(process.execPath, [compiler, '-p', 'tsconfig.build.json'], { cwd: fileURLToPath(sdk), stdio: 'inherit' });

const built = (extension: string) =>
  readdirSync(dist, { recursive: true, encoding: 'utf8' }).filter((name) => name.endsWith(extension));
const rewrite = (name: string, change: (text: string) => string) => {
  const file = new URL(name, dist);
  writeFileSync(file, change(readFileSync(file, 'utf8')));
};

// The compiler rewrites what the JavaScript imports from .ts to .js, but not the worker's location, which bundlers
// read as it is spelled: once for Node's worker threads, once for Web Workers.
const spelled = /new URL\((['"])\.\/worker\.ts\1, import\.meta\.url\)/g;
rewrite('compact/pool.js', (text) => {
  const found = text.match(spelled)?.length ?? 0;
  if (found !== 2) throw new Error(`expected the worker's location twice in dist/compact/pool.js, found it ${found} times`);
  return text.replace(spelled, "new URL('./worker.js', import.meta.url)");
});

// Nor does it rewrite the declarations, which older compilers cannot follow to a .ts file that is not there.
const specifier = /(\b(?:from|import)\s*\(?\s*['"]\.{1,2}\/[^'"]*)\.ts(['"])/g;
for (const name of built('.d.ts')) rewrite(name, (text) => text.replace(specifier, '$1.js$2'));

// Nothing built may still point at a TypeScript file.
const leftover = /(?:\bfrom\s*|\bimport\s*\(?\s*|new URL\(\s*)(['"])[^'"]*\.ts\1/;
for (const name of [...built('.js'), ...built('.d.ts')]) {
  const line = readFileSync(new URL(name, dist), 'utf8')
    .split('\n')
    .find((text) => leftover.test(text));
  if (line) throw new Error(`dist/${name} still points at a TypeScript file: ${line.trim()}`);
}
console.log(`dist/: ${built('.js').length} modules`);
