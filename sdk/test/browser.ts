// Runs SDK code in a real browser for the tests: a headless Chrome with a temporary profile of its own, driven over
// the DevTools protocol. The SDK's TypeScript is served straight from src/ with the types stripped, the way a dev
// server serves it, so the page runs the same files as Node, Web Workers included.
import { spawn } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { createServer } from 'node:http';
import { stripTypeScriptTypes } from 'node:module';
import type { AddressInfo } from 'node:net';
import { availableParallelism, tmpdir } from 'node:os';
import { extname, join, normalize, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

const SDK = fileURLToPath(new URL('..', import.meta.url));

const CHROMES = [
  '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
  '/Applications/Chromium.app/Contents/MacOS/Chromium',
  '/usr/bin/google-chrome',
  '/usr/bin/google-chrome-stable',
  '/usr/bin/chromium',
  '/usr/bin/chromium-browser',
];

/** The Chrome to test with: CHROME_PATH, or a usual install. SDK_SKIP_BROWSER=1 skips the browser tests. */
export const chromePath: string | undefined = process.env.SDK_SKIP_BROWSER
  ? undefined
  : (process.env.CHROME_PATH ?? CHROMES.find((path) => existsSync(path)));

/**
 * A time limit for work the signer spreads over every core, given for a 10-core laptop and stretched in proportion on
 * a machine with fewer cores (a CI runner has two or four). The limit only catches a hang: a slow machine still finishes.
 */
export function scaledToCores(ms: number): number {
  return Math.round(ms * Math.max(1, 10 / availableParallelism()));
}

const sleep =(ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

/** Serves `page` at /, and the SDK's src/ (types stripped) and wasm/ folders, on http://localhost (WebAuthn takes no IP). */
export async function serveSdk(page: string): Promise<{ url: string; close(): Promise<void> }> {
  const server = createServer((req, res) => {
    const path = decodeURIComponent(new URL(req.url ?? '/', 'http://localhost').pathname);
    if (path === '/') {
      res.setHeader('content-type', 'text/html; charset=utf-8');
      return res.end(page);
    }
    const file = normalize(join(SDK, path));
    const served = [join(SDK, 'src') + sep, join(SDK, 'wasm') + sep].some((dir) => file.startsWith(dir));
    if (served && existsSync(file) && extname(file) === '.ts') {
      res.setHeader('content-type', 'text/javascript; charset=utf-8');
      return res.end(stripTypeScriptTypes(readFileSync(file, 'utf8')));
    }
    if (served && existsSync(file) && extname(file) === '.wasm') {
      res.setHeader('content-type', 'application/wasm');
      return res.end(readFileSync(file));
    }
    res.statusCode = 404;
    res.end('not found');
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  return {
    url: `http://localhost:${(server.address() as AddressInfo).port}/`,
    close: () => new Promise((resolve) => server.close(() => resolve())),
  };
}

/** DevTools protocol messages are untyped JSON. */
type Json = any;

/** A DevTools protocol connection with flat sessions. */
class DevTools {
  readonly #socket: WebSocket;
  readonly #pending = new Map<number, { resolve(result: Json): void; reject(error: Error): void }>();
  readonly #listeners: { method: string; sessionId?: string; listener(params: Json): void }[] = [];
  #nextId = 1;

  static async connect(url: string): Promise<DevTools> {
    const socket = new WebSocket(url);
    await new Promise<void>((resolve, reject) => {
      socket.onopen = () => resolve();
      socket.onerror = () => reject(new Error(`could not connect to Chrome at ${url}`));
    });
    return new DevTools(socket);
  }

  constructor(socket: WebSocket) {
    this.#socket = socket;
    socket.onmessage = (event) => {
      const message = JSON.parse(String(event.data));
      if (message.id !== undefined) {
        const pending = this.#pending.get(message.id);
        this.#pending.delete(message.id);
        if (message.error) pending?.reject(new Error(message.error.message));
        else pending?.resolve(message.result);
        return;
      }
      for (const { method, sessionId, listener } of this.#listeners) {
        if (method === message.method && sessionId === message.sessionId) listener(message.params);
      }
    };
  }

  send(method: string, params: object = {}, sessionId?: string): Promise<Json> {
    const id = this.#nextId++;
    this.#socket.send(JSON.stringify({ id, method, params, ...(sessionId ? { sessionId } : {}) }));
    return new Promise((resolve, reject) => this.#pending.set(id, { resolve, reject }));
  }

  on(method: string, sessionId: string, listener: (params: Json) => void): void {
    this.#listeners.push({ method, sessionId, listener });
  }

  close(): void {
    this.#socket.close();
  }
}

export interface Page {
  /** Evaluates an expression in the page, awaiting a promise, and returns its value as JSON. */
  evaluate<T>(expression: string): Promise<T>;
  /** Sends a DevTools protocol command to the page, such as WebAuthn.addVirtualAuthenticator. */
  send(method: string, params?: object): Promise<Json>;
  /** Waits until `expression` is true, reporting the page's uncaught errors on timeout. */
  until(expression: string, timeoutMs?: number): Promise<void>;
  close(): Promise<void>;
}

/** Opens `url` in a new headless Chrome. */
export async function openPage(url: string): Promise<Page> {
  if (!chromePath) throw new Error('no Chrome to test with');
  const profile = mkdtempSync(join(tmpdir(), 'sdk-chrome-'));
  const chrome = spawn(
    chromePath,
    [
      '--headless=new',
      '--remote-debugging-port=0',
      `--user-data-dir=${profile}`,
      '--no-first-run',
      '--no-default-browser-check',
      '--disable-extensions',
      '--disable-background-networking',
      '--disable-component-update',
      '--disable-default-apps',
      '--disable-sync',
      '--metrics-recording-only',
      '--mute-audio',
      'about:blank',
    ],
    { stdio: 'ignore' },
  );
  let devtools: DevTools | undefined;
  const stop = async () => {
    devtools?.close();
    if (chrome.exitCode === null) {
      const exited = new Promise((resolve) => chrome.once('exit', resolve));
      chrome.kill('SIGKILL');
      await exited;
    }
    // Chrome's other processes can outlive it by a moment and still write to the profile: removing it then fails with
    // ENOTEMPTY, which rmSync retries.
    rmSync(profile, { recursive: true, force: true, maxRetries: 20, retryDelay: 50 });
  };
  try {
    const portFile = join(profile, 'DevToolsActivePort');
    for (const deadline = Date.now() + 30_000; !existsSync(portFile) || !readFileSync(portFile, 'utf8').includes('\n'); ) {
      if (chrome.exitCode !== null) throw new Error(`Chrome exited with code ${chrome.exitCode}`);
      if (Date.now() > deadline) throw new Error('Chrome did not open its DevTools port');
      await sleep(100);
    }
    const [port, path] = readFileSync(portFile, 'utf8').split('\n');
    devtools = await DevTools.connect(`ws://127.0.0.1:${port}${path}`);
    const { targetId } = await devtools.send('Target.createTarget', { url: 'about:blank' });
    const { sessionId } = await devtools.send('Target.attachToTarget', { targetId, flatten: true });
    const errors: string[] = [];
    devtools.on('Runtime.exceptionThrown', sessionId, ({ exceptionDetails }) =>
      errors.push(exceptionDetails?.exception?.description ?? exceptionDetails?.text),
    );
    await devtools.send('Runtime.enable', {}, sessionId);
    await devtools.send('Page.navigate', { url }, sessionId);
    const connection = devtools;
    const evaluate = async <T>(expression: string): Promise<T> => {
      const { result, exceptionDetails } = await connection.send(
        'Runtime.evaluate',
        { expression, awaitPromise: true, returnByValue: true },
        sessionId,
      );
      if (exceptionDetails) throw new Error(exceptionDetails.exception?.description ?? exceptionDetails.text);
      return result.value as T;
    };
    return {
      evaluate,
      send: (method, params = {}) => connection.send(method, params, sessionId),
      async until(expression, timeoutMs = 20_000) {
        for (const deadline = Date.now() + timeoutMs; !(await evaluate<boolean>(expression)); await sleep(100)) {
          if (Date.now() > deadline) throw new Error(`the page never got to \`${expression}\`: ${errors.join('; ') || 'no error'}`);
        }
      },
      close: stop,
    };
  } catch (err) {
    await stop();
    throw err;
  }
}
