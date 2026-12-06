// What the compatibility tests share: the packed SDK unpacked into fresh project folders, commands, servers and
// the browsers. Everything made here goes to compat/.work/, which each run starts over.
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { cpSync, existsSync, mkdirSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { stripTypeScriptTypes } from 'node:module';
import type { AddressInfo } from 'node:net';
import { extname, join, normalize, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { type Browser, chromium, firefox, webkit } from 'playwright';
import { type Address, type Hex, concatHex, keccak256, slice, toBytes } from 'viem';
import { createCompactPQSigner, pqOwnerDigest } from '../../sdk/src/index.ts';
import { chromePath } from '../../sdk/test/browser.ts';
import type { Signed } from '../app/page.ts';

const COMPAT = fileURLToPath(new URL('..', import.meta.url));
const SDK = fileURLToPath(new URL('../../sdk', import.meta.url));
const WORK = join(COMPAT, '.work');
/** A project with the packed SDK in its node_modules: a copy of app/. */
export const APP = join(WORK, 'app');
/** Two copies of the Next.js project, one for each of its bundlers. */
export const NEXT = { turbopack: join(WORK, 'next-turbopack'), webpack: join(WORK, 'next-webpack') };
/** The fixture key, kept between runs: making it takes a quarter of a minute. */
const KEY_FILE = join(WORK, 'key.json');

/** A tool installed in compat/node_modules. */
export const bin = (name: string): string => join(COMPAT, 'node_modules', '.bin', name);

const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

/** Runs a command to its end, for ten minutes at most. `output` is what it printed, on both streams. */
export function exec(command: string, args: string[], cwd: string, env: Record<string, string> = {}): { status: number; output: string } {
  const options = { cwd, env: { ...process.env, ...env }, encoding: 'utf8', maxBuffer: 1 << 26, timeout: 600_000, killSignal: 'SIGKILL' } as const;
  const done = spawnSync(command, args, options);
  if (done.error) throw new Error(`${command} ${args.join(' ')} did not run to its end: ${done.error.message}`);
  return { status: done.status ?? 1, output: `${done.stdout}${done.stderr}` };
}

/** Runs a command that has to succeed and returns what it printed; a failure carries the end of it. */
export function run(command: string, args: string[], cwd: string, env: Record<string, string> = {}): string {
  const { status, output } = exec(command, args, cwd, env);
  if (status !== 0) throw new Error(`${command} ${args.join(' ')} failed (exit code ${status}):\n${output.slice(-4000)}`);
  return output;
}

/**
 * Builds the SDK, packs it with `npm pack` and unpacks the tarball as node_modules/@capweir/sdk of fresh copies of
 * app/ and next/. What the SDK depends on resolves, a few folders up, to compat/node_modules. Returns the paths in
 * the tarball.
 */
export function installPacked(): string[] {
  mkdirSync(WORK, { recursive: true });
  for (const name of readdirSync(WORK)) {
    if (join(WORK, name) !== KEY_FILE) rmSync(join(WORK, name), { recursive: true, force: true });
  }
  // Built here and packed without scripts, so that the tarball is this build whatever npm is set to run.
  run(process.execPath, ['scripts/build.ts'], SDK);
  run('npm', ['pack', '--ignore-scripts', '--pack-destination', WORK], SDK);
  const tarball = readdirSync(WORK).find((name) => name.endsWith('.tgz'));
  assert.ok(tarball, 'npm pack left a tarball');
  const projects: [string, string][] = [
    ['app', APP],
    ['next', NEXT.turbopack],
    ['next', NEXT.webpack],
  ];
  for (const [from, to] of projects) {
    cpSync(join(COMPAT, from), to, { recursive: true });
    const installed = join(to, 'node_modules', '@capweir/sdk');
    mkdirSync(installed, { recursive: true });
    run('tar', ['-xzf', join(WORK, tarball), '-C', installed, '--strip-components=1'], WORK);
    // The Next.js page is JavaScript: the same page as the others, with its types taken off.
    if (from === 'next') {
      writeFileSync(join(to, 'app', 'signer-page.js'), stripTypeScriptTypes(readFileSync(join(COMPAT, 'app', 'page.ts'), 'utf8')));
    }
  }
  return run('tar', ['-tzf', join(WORK, tarball)], WORK)
    .trim()
    .split('\n')
    .map((path) => path.replace(/^package\//, ''))
    .sort();
}

export interface Key {
  secretKey: Hex;
  publicKey: Hex;
  cache: Hex;
  /** The PQOwner digest of the native signer's vector. */
  message: Hex;
  /** The native signer's deterministic signature of it. */
  expected: Hex;
  /** A file with all of the above, for the Node scripts. */
  file: string;
}

/** The key of the native signer's vectors (contracts/test/fixtures) and the PQOwner digest they sign. */
export async function fixtureKey(): Promise<Key> {
  const fixture: { pqOwner: { address: Address; chainId: number; publicKey: Hex; hash: Hex; signature: Hex } } = JSON.parse(
    readFileSync(join(COMPAT, '..', 'contracts', 'test', 'fixtures', 'slh-dsa-sha2-128-24.json'), 'utf8'),
  );
  const { address, chainId, publicKey, hash, signature } = fixture.pqOwner;
  let keys: { secretKey: Hex; publicKey: Hex; cache: Hex } | undefined;
  if (existsSync(KEY_FILE)) keys = JSON.parse(readFileSync(KEY_FILE, 'utf8'));
  if (keys?.publicKey !== publicKey) {
    // The seed of scripts/gen-fixtures-128-24.ts in the SDK.
    const seed = slice(concatHex([keccak256(toBytes('fixture-128-24-seed-0-a')), keccak256(toBytes('fixture-128-24-seed-0-b'))]), 0, 48);
    const signer = createCompactPQSigner();
    try {
      keys = await signer.generateKeyPair(seed);
    } finally {
      signer.close();
    }
    assert.equal(keys.publicKey, publicKey, 'the fixture key');
  }
  const key = { ...keys, message: pqOwnerDigest({ chainId, pqOwner: address, hash }), expected: signature, file: KEY_FILE };
  mkdirSync(WORK, { recursive: true });
  writeFileSync(KEY_FILE, JSON.stringify(key));
  return key;
}

/** Something that answers at `url` until closed. */
export interface Site {
  url: string;
  close(): Promise<void>;
}

const TYPES: Record<string, string> = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.mjs': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json',
  '.wasm': 'application/wasm',
};

/** Serves a folder as a static site on http://localhost, as a build is deployed. */
export async function serve(root: string): Promise<Site> {
  const server = createServer((req, res) => {
    let file = normalize(join(root, decodeURIComponent(new URL(req.url ?? '/', 'http://localhost').pathname)));
    if (file !== root && !file.startsWith(root + sep)) return void res.writeHead(403).end('outside the site');
    if (existsSync(file) && statSync(file).isDirectory()) file = join(file, 'index.html');
    if (!existsSync(file)) return void res.writeHead(404).end('not found');
    res.setHeader('content-type', TYPES[extname(file)] ?? 'application/octet-stream');
    res.end(readFileSync(file));
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  return {
    url: `http://localhost:${(server.address() as AddressInfo).port}/`,
    close: () => new Promise((resolve) => server.close(() => resolve())),
  };
}

/** A port nothing listens on at the moment. */
async function freePort(): Promise<number> {
  const server = createServer();
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address() as AddressInfo;
  await new Promise((resolve) => server.close(resolve));
  return port;
}

/** The servers started and not yet closed, by what stops each: none may outlive the tests, however they end. */
const servers = new Set<() => void>();
process.on('exit', () => {
  for (const stop of servers) stop();
});
for (const signal of ['SIGINT', 'SIGTERM', 'SIGHUP'] as const) process.on(signal, () => process.exit(1));

/** Starts a server of a tool's own on a free port (`args` gets it) and waits until it answers. */
export async function start(command: string, args: (port: number) => string[], cwd: string, env: Record<string, string> = {}): Promise<Site> {
  const port = await freePort();
  const url = `http://localhost:${port}/`;
  // Its own process group, so that closing it also stops what it started.
  const child = spawn(command, args(port), { cwd, env: { ...process.env, ...env }, stdio: ['ignore', 'pipe', 'pipe'], detached: true });
  let output = '';
  child.stdout.on('data', (chunk) => (output += chunk));
  child.stderr.on('data', (chunk) => (output += chunk));
  const stop = () => {
    if (child.exitCode !== null || child.signalCode !== null || child.pid === undefined) return;
    try {
      process.kill(-child.pid, 'SIGKILL');
    } catch {
      child.kill('SIGKILL');
    }
  };
  servers.add(stop);
  const close = async () => {
    servers.delete(stop);
    if (child.exitCode !== null || child.signalCode !== null || child.pid === undefined) return;
    const exited = new Promise((resolve) => child.once('exit', resolve));
    stop();
    await exited;
  };
  for (const deadline = Date.now() + 60_000; ; await sleep(200)) {
    if (child.exitCode !== null) throw new Error(`${command} stopped (exit code ${child.exitCode}):\n${output.slice(-4000)}`);
    if (await fetch(url).then((res) => res.ok, () => false)) return { url, close };
    if (Date.now() > deadline) {
      await close();
      throw new Error(`${command} did not answer at ${url}:\n${output.slice(-4000)}`);
    }
  }
}

const NO_BUILD = 'its Playwright build is not installed: npm run browsers';

/** The browsers to test in: the Chrome installed on this machine, and Playwright's builds of Firefox and WebKit. */
export const ENGINES: Record<string, { skip: string | false; launch(): Promise<Browser> }> = {
  Chrome: {
    skip: chromePath ? false : 'no Chrome found (set CHROME_PATH)',
    launch: () => chromium.launch({ executablePath: chromePath }),
  },
  Firefox: { skip: existsSync(firefox.executablePath()) ? false : NO_BUILD, launch: () => firefox.launch() },
  WebKit: { skip: existsSync(webkit.executablePath()) ? false : NO_BUILD, launch: () => webkit.launch() },
};

/** Opens `url` in a new page of the browser and signs the vector's digest there. */
export async function signOn(browser: Browser, url: string, key: Key): Promise<Signed> {
  const page = await browser.newPage();
  const errors: string[] = [];
  page.on('pageerror', (err) => errors.push(err.message));
  try {
    await page.goto(url);
    await page.waitForFunction('window.loaded === true', undefined, { timeout: 60_000 });
    const { secretKey, publicKey, cache, message } = key;
    return (await page.evaluate(`window.sign(${JSON.stringify({ secretKey, publicKey, cache, message })})`)) as Signed;
  } catch (err) {
    const seen = errors.length > 0 ? ` (errors on the page: ${errors.join('; ')})` : '';
    throw new Error(`${err instanceof Error ? err.message : String(err)}${seen}`);
  } finally {
    await page.close();
  }
}
