// The SDK as another project gets it: packed by `npm pack`, unpacked into node_modules, then used from Node, built
// by each bundler and run in real browsers. Every case signs the native signer's PQOwner vector with the compact
// signer and has to reproduce it byte for byte, so a worker or a signer module that did not arrive cannot pass.
//
// About two minutes. The bundlers run with the settings a new project has, except where a comment says otherwise.
import assert from 'node:assert/strict';
import { readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';
import { after, before, describe, test } from 'node:test';
import type { Browser } from 'playwright';
import { APP, ENGINES, type Key, NEXT, type Site, bin, exec, fixtureKey, installPacked, run, serve, signOn, start } from './helpers.ts';

const manifest = (folder: string) => JSON.parse(readFileSync(new URL(`../../${folder}/package.json`, import.meta.url), 'utf8'));
const html = (script: string) => `<!doctype html>\n<meta charset="utf-8" />\n<title>compact signer</title>\n${script}\n`;
/** Parts of a signature: one per FORS subtree, the XMSS path, and the end. */
const TICKS = 98;

/**
 * A build's output for browsers, after a look at what it ships: the signer module once, no TypeScript among the
 * assets, and nothing of the machine that built it. A bundler puts a file's own path wherever the code reads
 * `import.meta.url` on its own, which the SDK therefore never does.
 */
function shipped(output: string): string {
  const files = readdirSync(output, { recursive: true, encoding: 'utf8' });
  assert.deepEqual(files.filter((name) => name.endsWith('.ts')), [], 'no source file among the assets');
  assert.equal(files.filter((name) => name.endsWith('.wasm')).length, 1, 'the signer module, once');
  for (const name of files.filter((file) => /\.(?:js|mjs|html)$/.test(file))) {
    const text = readFileSync(join(output, name), 'utf8');
    assert.ok(!text.includes(homedir()) && !text.includes(APP), `${name} holds a path of the machine that built it`);
  }
  return output;
}

async function nextSite(app: string, bundler: string[]): Promise<Site> {
  const env = { NEXT_TELEMETRY_DISABLED: '1' };
  const output = run(bin('next'), ['build', ...bundler], app, env);
  assert.doesNotMatch(output, /topLevelAwait|Module not found/, 'a clean build');
  shipped(join(app, '.next', 'static'));
  return start(bin('next'), (port) => ['start', '-p', String(port)], app, env);
}

/** The page of app/ (page.ts), built or served one way each. */
const SITES: Record<string, () => Promise<Site>> = {
  // The package's files as they are, for a page that uses no bundler.
  'no bundler': async () => {
    const site = await serve(APP);
    return { url: `${site.url}plain.html`, close: site.close };
  },
  Vite: async () => {
    run(bin('vite'), ['build', '--outDir', 'dist-vite'], APP);
    return serve(shipped(join(APP, 'dist-vite')));
  },
  // The dev server bundles what is in node_modules in advance, which moves the SDK's code away from its worker.
  'Vite’s dev server': () => start(bin('vite'), (port) => ['--port', String(port), '--strictPort'], APP),
  webpack: async () => {
    const output = run(bin('webpack'), ['-c', 'webpack.config.cjs'], APP);
    assert.match(output, /compiled successfully/);
    writeFileSync(join(APP, 'dist-webpack', 'index.html'), html('<script src="main.js"></script>'));
    return serve(shipped(join(APP, 'dist-webpack')));
  },
  Rspack: async () => {
    const output = run(bin('rspack'), ['build', '-c', 'rspack.config.cjs'], APP);
    assert.match(output, /compiled successfully/);
    writeFileSync(join(APP, 'dist-rspack', 'index.html'), html('<script src="main.js"></script>'));
    return serve(shipped(join(APP, 'dist-rspack')));
  },
  Parcel: async () => {
    // --no-autoinstall: Parcel adds a polyfill to the project when code reaches for a Node module or `process`.
    // --cache-dir: even with --no-cache it makes the folder, by default next to the nearest lockfile.
    const flags = ['--dist-dir', 'dist-parcel', '--no-cache', '--cache-dir', '.parcel-cache', '--no-autoinstall'];
    const output = run(bin('parcel'), ['build', 'index.html', ...flags], APP);
    assert.doesNotMatch(output, /polyfill/i);
    return serve(shipped(join(APP, 'dist-parcel')));
  },
  // esbuild follows no `new URL(..., import.meta.url)`: main.esbuild.ts gives the signer both locations.
  'esbuild, with the worker and wasm options': async () => {
    const entries = ['main=main.esbuild.ts', 'signer-worker=@capweir/sdk/worker'];
    const flags = ['--bundle', '--format=esm', '--target=es2022', '--outdir=dist-esbuild', '--loader:.wasm=file'];
    const output = run(bin('esbuild'), [...entries, ...flags, '--log-level=warning'], APP);
    assert.equal(output.trim(), '', 'no warning');
    writeFileSync(join(APP, 'dist-esbuild', 'index.html'), html('<script type="module" src="main.js"></script>'));
    return serve(shipped(join(APP, 'dist-esbuild')));
  },
  'Next.js with Turbopack': () => nextSite(NEXT.turbopack, []),
  'Next.js with webpack': () => nextSite(NEXT.webpack, ['--webpack']),
};

/** Chrome runs every site. The other two run the package as it is, a worker built as a classic script and one as a chunk. */
const SITES_IN: Record<string, string[]> = {
  Chrome: Object.keys(SITES),
  Firefox: ['no bundler', 'Vite', 'webpack'],
  WebKit: ['no bundler', 'Vite', 'webpack'],
};

describe('the SDK as a package', { timeout: 900_000 }, () => {
  let files: string[];
  let key: Key;
  const sites = new Map<string, Promise<Site>>();
  /** Builds a site the first time it is asked for, and keeps it up until the end. */
  const site = (name: string): Promise<Site> => {
    let opened = sites.get(name);
    if (!opened) sites.set(name, (opened = SITES[name]()));
    return opened;
  };

  before(async () => {
    files = installPacked();
    key = await fixtureKey();
  });
  after(async () => {
    for (const opened of sites.values()) await (await opened.catch(() => undefined))?.close();
  });

  test('packs its JavaScript, its declarations, the signer module, its README and its license, and nothing else', () => {
    const sdk = manifest('sdk');
    const extra = files.filter((path) => !/^(?:package\.json|README\.md|LICENSE|wasm\/slh-dsa-sha2-128-24\.wasm|dist\/[\w/.-]+\.(?:js|d\.ts))$/.test(path));
    assert.deepEqual(extra, []);
    // Every path the package offers is in the tarball.
    const offered = (target: unknown): string[] =>
      typeof target === 'string' ? [target] : Object.values(target as Record<string, unknown>).flatMap(offered);
    for (const target of [sdk.main, sdk.types, ...offered(sdk.exports)]) {
      assert.ok(files.includes(target.replace(/^\.\//, '')), `${target} is packed`);
    }
    // The unpacked package finds what it depends on in compat/node_modules, so the two lists have to agree.
    assert.deepEqual(manifest('compat').dependencies, sdk.dependencies);
  });

  test('signs in Node from node_modules, on worker threads', () => {
    const result = JSON.parse(run(process.execPath, ['node.mjs', key.file], APP));
    assert.equal(result.signature, key.expected);
    assert.equal(result.valid, true);
    assert.deepEqual(result.api, ['function', 'function']);
  });

  test('loads with require as well: no file of it awaits at the top level', () => {
    const script = 'console.log(typeof require("@capweir/sdk").createCompactPQSigner, typeof require("@capweir/sdk/compact").createCompactPQSigner)';
    assert.equal(run(process.execPath, ['--input-type=commonjs', '-e', script], APP).trim(), 'function function');
    // The worker is a file of its own, loaded by none of the others. Required on the main thread it runs and says
    // what it is; a top-level await in it, which a worker built as a classic script cannot have, would be refused.
    const worker = exec(process.execPath, ['--input-type=commonjs', '-e', 'require("@capweir/sdk/worker")'], APP);
    assert.match(worker.output, /runs as a worker thread of the compact signer/);
    assert.doesNotMatch(worker.output, /ERR_REQUIRE_ASYNC_MODULE/);
  });

  test('its declarations hold in a project without Node’s types', () => {
    // app/types.ts has the lines that must not compile.
    run(bin('tsc'), ['-p', 'tsconfig.json'], APP);
  });

  test('in a bundle for Node it asks for the worker’s location, and signs once it has it', () => {
    const whatToDo = 'if a bundler built this, say where the signer’s files are with the worker and wasm options';
    const common = ['--bundle', '--platform=node', '--format=esm', '--log-level=warning'];
    // esbuild ships neither the worker nor the module; whichever is missed first, the error says what to do.
    run(bin('esbuild'), ['node.mjs', '--outfile=dist-node/alone.mjs', ...common], APP);
    const alone = exec(process.execPath, ['dist-node/alone.mjs', key.file], APP);
    assert.notEqual(alone.status, 0);
    assert.match(alone.output, new RegExp(`the signer(?:'s worker| module) is not next to the SDK's code \\(.*\\): ${whatToDo}`));

    // webpack ships the module but not a worker that runs, and would otherwise look for it where the bundle was built.
    run(bin('webpack'), ['-c', 'webpack.node.config.cjs'], APP);
    const packed = exec(process.execPath, ['dist-webpack-node/alone.cjs', key.file], APP);
    assert.notEqual(packed.status, 0);
    assert.match(packed.output, new RegExp(`the signer's worker is not next to the SDK's code \\(Cannot find module .*\\): ${whatToDo}`));
    assert.ok(!readFileSync(join(APP, 'dist-webpack-node', 'alone.cjs'), 'utf8').includes(APP), 'no path of the machine that built it');

    const entries = ['main=node.bundled.mjs', 'signer-worker=@capweir/sdk/worker'];
    run(bin('esbuild'), [...entries, '--outdir=dist-node', '--out-extension:.js=.mjs', '--loader:.wasm=file', ...common], APP);
    const result = JSON.parse(run(process.execPath, ['dist-node/main.mjs', key.file], APP));
    assert.equal(result.signature, key.expected);
    assert.equal(result.valid, true);
  });

  for (const [engine, { skip, launch }] of Object.entries(ENGINES)) {
    describe(`in ${engine}`, { skip }, () => {
      let browser: Browser;
      before(async () => {
        browser = await launch();
      });
      after(() => browser?.close());

      for (const name of SITES_IN[engine]) {
        test(name, async () => {
          const result = await signOn(browser, (await site(name)).url, key);
          const version = /(?:Chrome|Firefox|Version)\/([\d.]+)/.exec(result.agent)?.[1];
          console.log(`# ${engine} ${version}, ${name}: ${result.seconds.toFixed(1)} s on ${result.workers} workers`);
          assert.equal(result.signature, key.expected, 'the native signer’s PQOwner vector');
          assert.equal(result.valid, true);
          assert.equal(result.ticks, TICKS, 'progress from every part');
          assert.equal(result.isolated, false, 'no cross-origin isolation needed');
          if (name !== 'no bundler') assert.deepEqual(result.api, ['function', 'function']);
        });
      }
    });
  }
});
