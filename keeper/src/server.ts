import { type IncomingMessage, type ServerResponse, createServer } from 'node:http';
import { type AddressInfo, isIPv6 } from 'node:net';
import { errorMessage } from './abi.ts';
import type { HttpConfig } from './config.ts';
import type { Keeper } from './keeper.ts';
import { InputError, parseFreezeRequest, parseInitiateRequest, parseRecoverRequest } from './relay.ts';

/** Room for a 16 KiB signature in hex plus the other fields. */
const MAX_BODY_BYTES = 64 * 1024;
/** Clients tracked by the rate limit; past this the oldest are forgotten. */
const MAX_CLIENTS = 10_000;

/** Clients are counted per address, IPv6 ones per /64, which one host usually holds whole. */
export function clientKey(address: string): string {
  if (address.startsWith('::ffff:')) return address.slice(7); // IPv4-mapped
  if (!isIPv6(address)) return address;
  const [head, tail = ''] = address.split('%')[0].split('::');
  const left = head ? head.split(':') : [];
  const right = tail ? tail.split(':') : [];
  const groups = [...left, ...Array<string>(Math.max(0, 8 - left.length - right.length)).fill('0'), ...right];
  return `${groups.slice(0, 4).map((g) => g.toLowerCase().replace(/^0+(?=.)/, '')).join(':')}::/64`;
}

export interface HttpServer {
  url: string;
  close(): Promise<void>;
}

class BodyTooLarge extends Error {}

function readBody(req: IncomingMessage): Promise<string> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let size = 0;
    req.on('data', (chunk: Buffer) => {
      size += chunk.length;
      if (size > MAX_BODY_BYTES) {
        req.pause();
        reject(new BodyTooLarge());
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

function send(res: ServerResponse, status: number, body: unknown): void {
  const text = JSON.stringify(body, (_, value: unknown) => (typeof value === 'bigint' ? value.toString() : value));
  res.writeHead(status, { 'content-type': 'application/json', 'cache-control': 'no-store' });
  res.end(text);
}

/**
 * GET /health answers 200 while the keeper's ticks complete and 503 otherwise, for an external uptime monitor:
 * the watcher needs a watcher. POST /relay/freeze, /relay/initiate and /relay/recover submit signed brakes,
 * escape-hatch starts and recovery starts.
 * The signatures authorize themselves; the endpoint only spends the keeper's gas, so it relays for watched Safes
 * only, simulates before queueing, skips repeats, and limits each client (X-Forwarded-For with `trustProxy`).
 */
export async function startHttpServer(
  keeper: Keeper,
  config: HttpConfig,
  log: (line: string) => void = (line) => console.error(line),
): Promise<HttpServer> {
  // Windows in insertion order, so the oldest come first: expired ones are pruned from the front.
  const hits = new Map<string, { start: number; count: number }>();
  const allowed = (client: string): boolean => {
    const now = Date.now();
    const entry = hits.get(client);
    if (entry !== undefined && now - entry.start < 60_000) {
      entry.count++;
      return entry.count <= config.requestsPerMinute;
    }
    hits.delete(client);
    for (const [key, value] of hits) {
      if (hits.size < MAX_CLIENTS && now - value.start < 60_000) break;
      hits.delete(key);
    }
    hits.set(client, { start: now, count: 1 });
    return true;
  };
  const clientOf = (req: IncomingMessage): string => {
    const forwarded = config.trustProxy ? String(req.headers['x-forwarded-for'] ?? '').split(',')[0].trim() : '';
    return clientKey(forwarded || req.socket.remoteAddress || 'unknown');
  };

  async function handle(req: IncomingMessage, res: ServerResponse): Promise<void> {
    const path = new URL(req.url ?? '/', 'http://keeper').pathname;
    if (path === '/health') {
      if (req.method !== 'GET' && req.method !== 'HEAD') return send(res, 405, { error: 'use GET' });
      const health = keeper.health();
      return send(res, health.ok ? 200 : 503, health);
    }
    const kinds = { '/relay/freeze': 'freeze', '/relay/initiate': 'initiate', '/relay/recover': 'recover' } as const;
    const kind = Object.hasOwn(kinds, path) ? kinds[path as keyof typeof kinds] : undefined;
    if (kind === undefined) return send(res, 404, { error: 'not found' });
    if (req.method !== 'POST') return send(res, 405, { error: 'use POST' });
    if (keeper.address === undefined) return send(res, 503, { error: 'this keeper has no key and only watches' });
    if (!allowed(clientOf(req))) return send(res, 429, { error: 'too many requests' });
    if (!(req.headers['content-type'] ?? '').toLowerCase().startsWith('application/json')) {
      return send(res, 415, { error: 'send the request as application/json' });
    }
    if (Number(req.headers['content-length'] ?? 0) > MAX_BODY_BYTES) {
      res.shouldKeepAlive = false;
      return send(res, 413, { error: `the body must be at most ${MAX_BODY_BYTES} bytes` });
    }

    let body: unknown;
    try {
      body = JSON.parse(await readBody(req));
    } catch (err) {
      if (err instanceof BodyTooLarge) {
        res.shouldKeepAlive = false;
        return send(res, 413, { error: `the body must be at most ${MAX_BODY_BYTES} bytes` });
      }
      return send(res, 400, { error: 'the body is not valid JSON' });
    }

    try {
      const result =
        kind === 'freeze'
          ? await keeper.relayFreeze(parseFreezeRequest(body))
          : kind === 'initiate'
            ? await keeper.relayInitiate(parseInitiateRequest(body))
            : await keeper.relayRecover(parseRecoverRequest(body));
      send(res, result.status === 'rejected' ? 422 : result.status === 'pending' ? 202 : 200, result);
    } catch (err) {
      if (err instanceof InputError) return send(res, 400, { error: err.message });
      log(`relay of a ${kind} failed: ${errorMessage(err)}`);
      send(res, 502, { error: 'the keeper could not complete the request; see its log' });
    }
  }

  const server = createServer((req, res) => {
    handle(req, res).catch((err: unknown) => {
      log(`HTTP handler failed: ${errorMessage(err)}`);
      if (!res.headersSent) send(res, 500, { error: 'internal error' });
    });
  });
  server.headersTimeout = 10_000;
  server.requestTimeout = 30_000;
  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(config.port, config.host, () => {
      server.off('error', reject);
      resolve();
    });
  });
  const address = server.address() as AddressInfo;
  const host = address.family === 'IPv6' ? `[${address.address}]` : address.address;
  return {
    url: `http://${host}:${address.port}`,
    close: () =>
      new Promise<void>((resolve) => {
        server.close(() => resolve());
        server.closeAllConnections();
      }),
  };
}
