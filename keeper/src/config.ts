import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { type Address, type Hex, getAddress, isAddress, isHex, keccak256, size, toBytes } from 'viem';

export type Severity = 'info' | 'warn' | 'critical';
export const SEVERITIES: readonly Severity[] = ['info', 'warn', 'critical'];

/** A refill threshold: a share of the pocket's cap, or an amount in whole token units ("0.5" = half a token). */
export type Amount = { percent: number } | { units: string };

export interface PocketConfig {
  id: Hex;
  label: string;
  minRefill?: Amount;
}

export interface SafeConfig {
  address: Address;
  label: string;
  pockets: PocketConfig[];
  /** Where to start reading this vault's events when the keeper first sees it, to learn pockets missing here. */
  fromBlock?: bigint;
}

export type WebhookFormat = 'json' | 'slack' | 'discord' | 'telegram';

export interface WebhookConfig {
  url: string;
  format: WebhookFormat;
  minSeverity: Severity;
  /** Telegram only: the chat that receives the messages. */
  chatId?: string;
}

/** The HTTP endpoint: /health for uptime monitors, /relay/* for signed brakes and escape-hatch starts. */
export interface HttpConfig {
  host: string;
  port: number;
  /** Per client address (per /64 for IPv6), for the relay endpoints. */
  requestsPerMinute: number;
  /** Behind a reverse proxy: take the client address from X-Forwarded-For. */
  trustProxy: boolean;
}

export interface KeeperConfig {
  rpcUrl: string;
  chainId: number;
  pocketModule: Address;
  escapeHatch: Address;
  /** The PQGuard deployment the vaults use, if any: a guard at this address is Capweir's own, not a stranger's. */
  pqGuard?: Address;
  /** Block explorer base URL, for links in alerts. */
  explorer?: string;
  /** Symbol of the chain's native coin, for pockets that hold it. */
  nativeSymbol: string;
  pollSeconds: number;
  /** Blocks to wait before reading events and state. */
  confirmations: number;
  /** For vaults seen for the first time: read their events from this block to learn pockets missing here. */
  fromBlock?: bigint;
  /** Largest block range per eth_getLogs request; halved automatically when a provider refuses it. */
  logChunk: number;
  stateFile: string;
  refill: { enabled: boolean; minRefill: Amount };
  /** Warn when the keeper's own balance falls below this many ether. */
  minKeeperBalance: string;
  /** Remind about a pending escape-hatch migration when this many seconds are left. */
  reminders: number[];
  safes: SafeConfig[];
  webhooks: WebhookConfig[];
  http?: HttpConfig;
}

export class ConfigError extends Error {}

type Json = Record<string, unknown>;

const DECIMAL = /^\d+(\.\d+)?$/;
const PERCENT = /^(\d+(\.\d+)?)%$/;
const DURATION = /^(\d+)(s|m|h|d)$/;
const UNIT_SECONDS: Record<string, number> = { s: 1, m: 60, h: 3600, d: 86_400 };

function fail(path: string, problem: string): never {
  throw new ConfigError(`${path} ${problem}`);
}

function object(value: unknown, path: string, keys: readonly string[]): Json {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) fail(path, 'must be an object');
  for (const key of Object.keys(value)) {
    if (!keys.includes(key)) fail(`${path}.${key}`, `is not a known setting (expected one of: ${keys.join(', ')})`);
  }
  return value as Json;
}

function array(value: unknown, path: string): unknown[] {
  if (!Array.isArray(value)) fail(path, 'must be an array');
  return value;
}

function string(value: unknown, path: string): string {
  if (typeof value !== 'string' || value === '') fail(path, 'must be a non-empty string');
  return value;
}

function url(value: unknown, path: string): string {
  const text = string(value, path);
  let parsed: URL | undefined;
  try {
    parsed = new URL(text);
  } catch {
    // reported below; the message must not repeat the URL, which may hold a token
  }
  if (!parsed || (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') || /\s/.test(text)) {
    fail(path, 'must be an http(s) URL');
  }
  return text;
}

function blockNumber(value: unknown, path: string): bigint {
  const valid =
    (typeof value === 'number' && Number.isSafeInteger(value) && value >= 0) ||
    (typeof value === 'string' && /^\d+$/.test(value));
  if (!valid) fail(path, 'must be a block number');
  return BigInt(value as number | string);
}

function address(value: unknown, path: string): Address {
  if (typeof value !== 'string' || !isAddress(value, { strict: false })) fail(path, 'must be an address');
  return getAddress(value);
}

function integer(value: unknown, path: string, min: number, max = Number.MAX_SAFE_INTEGER): number {
  if (typeof value !== 'number' || !Number.isInteger(value) || value < min || value > max) {
    fail(path, `must be an integer from ${min} to ${max}`);
  }
  return value;
}

function boolean(value: unknown, path: string): boolean {
  if (typeof value !== 'boolean') fail(path, 'must be true or false');
  return value;
}

/** Seconds, as a number or as "30s", "15m", "12h", "1d". */
export function parseDuration(value: unknown, path: string): number {
  if (typeof value === 'number') return integer(value, path, 0);
  const match = typeof value === 'string' ? DURATION.exec(value) : null;
  if (!match) fail(path, 'must be a number of seconds or a duration such as "15m", "12h" or "1d"');
  return Number(match[1]) * UNIT_SECONDS[match[2]];
}

export function parseAmount(value: unknown, path: string): Amount {
  if (typeof value !== 'string') fail(path, 'must be a string: a share of the cap ("25%") or token units ("0.5")');
  const percent = PERCENT.exec(value);
  if (percent) {
    const share = Number(percent[1]);
    if (share <= 0 || share > 100) fail(path, 'must be a share above 0% and at most 100%');
    return { percent: share };
  }
  if (DECIMAL.test(value)) return { units: value };
  fail(path, 'must be a share of the cap ("25%") or an amount in token units ("0.5")');
}

function severity(value: unknown, path: string): Severity {
  if (!SEVERITIES.includes(value as Severity)) fail(path, `must be one of: ${SEVERITIES.join(', ')}`);
  return value as Severity;
}

/** A pocket is named by its bytes32 id or by a label, whose id is keccak256(label) as in the demo. */
function pocket(value: unknown, path: string): PocketConfig {
  if (typeof value === 'string') return pocket({ [isHex(value) && size(value) === 32 ? 'id' : 'label']: value }, path);
  const raw = object(value, path, ['id', 'label', 'minRefill']);
  if (raw.id === undefined && raw.label === undefined) fail(path, 'needs an id or a label');
  let id: Hex;
  if (raw.id !== undefined) {
    if (typeof raw.id !== 'string' || !isHex(raw.id) || size(raw.id) !== 32) fail(`${path}.id`, 'must be 32 bytes of hex');
    id = raw.id.toLowerCase() as Hex;
  } else {
    id = keccak256(toBytes(string(raw.label, `${path}.label`)));
  }
  const label = raw.label === undefined ? `${id.slice(0, 10)}…` : string(raw.label, `${path}.label`);
  const minRefill = raw.minRefill === undefined ? undefined : parseAmount(raw.minRefill, `${path}.minRefill`);
  return { id, label, minRefill };
}

function safe(value: unknown, path: string): SafeConfig {
  const raw = object(value, path, ['address', 'label', 'pockets', 'fromBlock']);
  const addr = address(raw.address, `${path}.address`);
  const pockets = raw.pockets === undefined ? [] : array(raw.pockets, `${path}.pockets`).map((p, i) => pocket(p, `${path}.pockets[${i}]`));
  const ids = new Set<string>();
  for (const [i, p] of pockets.entries()) {
    if (ids.has(p.id)) fail(`${path}.pockets[${i}]`, `repeats pocket ${p.id}`);
    ids.add(p.id);
  }
  const label = raw.label === undefined ? `${addr.slice(0, 6)}…${addr.slice(-4)}` : string(raw.label, `${path}.label`);
  const fromBlock = raw.fromBlock === undefined ? undefined : blockNumber(raw.fromBlock, `${path}.fromBlock`);
  return { address: addr, label, pockets, fromBlock };
}

function webhook(value: unknown, path: string): WebhookConfig {
  const raw = object(value, path, ['url', 'format', 'minSeverity', 'chatId']);
  const formats: WebhookFormat[] = ['json', 'slack', 'discord', 'telegram'];
  const format = (raw.format ?? 'json') as WebhookFormat;
  if (!formats.includes(format)) fail(`${path}.format`, `must be one of: ${formats.join(', ')}`);
  const hook: WebhookConfig = {
    url: url(raw.url, `${path}.url`),
    format,
    minSeverity: raw.minSeverity === undefined ? 'warn' : severity(raw.minSeverity, `${path}.minSeverity`),
  };
  if (format === 'telegram') hook.chatId = string(raw.chatId, `${path}.chatId`);
  else if (raw.chatId !== undefined) fail(`${path}.chatId`, 'is only used by the telegram format');
  return hook;
}

function http(value: unknown, path: string): HttpConfig {
  const raw = object(value, path, ['listen', 'requestsPerMinute', 'trustProxy']);
  const listen = raw.listen === undefined ? '127.0.0.1:8402' : String(raw.listen);
  const colon = listen.lastIndexOf(':');
  const host = colon === -1 ? '127.0.0.1' : listen.slice(0, colon).replace(/^\[(.*)\]$/, '$1') || '127.0.0.1';
  const port = Number(colon === -1 ? listen : listen.slice(colon + 1));
  if (!Number.isInteger(port) || port < 0 || port > 65_535) fail(`${path}.listen`, 'must be "host:port" or a port');
  return {
    host,
    port,
    requestsPerMinute:
      raw.requestsPerMinute === undefined ? 30 : integer(raw.requestsPerMinute, `${path}.requestsPerMinute`, 1),
    trustProxy: raw.trustProxy === undefined ? false : boolean(raw.trustProxy, `${path}.trustProxy`),
  };
}

/** Replaces every ${NAME} inside the config's strings with the environment variable NAME. */
export function interpolate(value: unknown, env: NodeJS.ProcessEnv, path = 'config'): unknown {
  if (typeof value === 'string') {
    return value.replace(/\$\{([A-Za-z_][A-Za-z0-9_]*)\}/g, (_, name: string) => {
      const found = env[name];
      if (found === undefined || found === '') fail(path, `uses \${${name}}, which is not set in the environment`);
      return found;
    });
  }
  if (Array.isArray(value)) return value.map((item, i) => interpolate(item, env, `${path}[${i}]`));
  if (typeof value === 'object' && value !== null) {
    return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, interpolate(v, env, `${path}.${k}`)]));
  }
  return value;
}

const TOP_LEVEL = [
  'rpcUrl',
  'chainId',
  'pocketModule',
  'escapeHatch',
  'pqGuard',
  'explorer',
  'nativeSymbol',
  'pollSeconds',
  'confirmations',
  'fromBlock',
  'logChunk',
  'stateFile',
  'refill',
  'minKeeperBalance',
  'safes',
  'alerts',
  'http',
] as const;

/** Validates a parsed config file. Relative paths resolve against `baseDir`, the config file's folder. */
export function parseConfig(input: unknown, baseDir: string, env: NodeJS.ProcessEnv = process.env): KeeperConfig {
  const raw = object(interpolate(input, env), 'config', TOP_LEVEL);
  const safes = array(raw.safes, 'config.safes').map((s, i) => safe(s, `config.safes[${i}]`));
  if (safes.length === 0) fail('config.safes', 'must list at least one Safe');
  const seen = new Set<string>();
  for (const [i, s] of safes.entries()) {
    if (seen.has(s.address)) fail(`config.safes[${i}]`, `repeats ${s.address}`);
    seen.add(s.address);
  }

  const refillRaw = object(raw.refill ?? {}, 'config.refill', ['enabled', 'minRefill']);
  const alerts = object(raw.alerts ?? {}, 'config.alerts', ['webhooks', 'reminders']);
  const reminders = (alerts.reminders === undefined ? ['12h', '6h', '3h', '1h', '15m'] : array(alerts.reminders, 'config.alerts.reminders'))
    .map((r, i) => parseDuration(r, `config.alerts.reminders[${i}]`))
    .sort((a, b) => b - a);

  const fromBlock = raw.fromBlock === undefined ? undefined : blockNumber(raw.fromBlock, 'config.fromBlock');

  const minKeeperBalance = raw.minKeeperBalance === undefined ? '0.001' : string(raw.minKeeperBalance, 'config.minKeeperBalance');
  if (!DECIMAL.test(minKeeperBalance)) fail('config.minKeeperBalance', 'must be an amount of ether such as "0.001"');

  return {
    rpcUrl: url(raw.rpcUrl, 'config.rpcUrl'),
    chainId: integer(raw.chainId, 'config.chainId', 1),
    pocketModule: address(raw.pocketModule, 'config.pocketModule'),
    escapeHatch: address(raw.escapeHatch, 'config.escapeHatch'),
    pqGuard: raw.pqGuard === undefined ? undefined : address(raw.pqGuard, 'config.pqGuard'),
    explorer: raw.explorer === undefined ? undefined : url(raw.explorer, 'config.explorer').replace(/\/+$/, ''),
    nativeSymbol: raw.nativeSymbol === undefined ? 'ETH' : string(raw.nativeSymbol, 'config.nativeSymbol'),
    pollSeconds: raw.pollSeconds === undefined ? 10 : integer(raw.pollSeconds, 'config.pollSeconds', 1, 86_400),
    confirmations: raw.confirmations === undefined ? 0 : integer(raw.confirmations, 'config.confirmations', 0, 1000),
    fromBlock,
    logChunk: raw.logChunk === undefined ? 2000 : integer(raw.logChunk, 'config.logChunk', 1),
    stateFile: resolve(baseDir, raw.stateFile === undefined ? 'keeper-state.json' : string(raw.stateFile, 'config.stateFile')),
    refill: {
      enabled: refillRaw.enabled === undefined ? true : boolean(refillRaw.enabled, 'config.refill.enabled'),
      minRefill: parseAmount(refillRaw.minRefill ?? '25%', 'config.refill.minRefill'),
    },
    minKeeperBalance,
    reminders,
    safes,
    webhooks: (alerts.webhooks === undefined ? [] : array(alerts.webhooks, 'config.alerts.webhooks')).map((w, i) =>
      webhook(w, `config.alerts.webhooks[${i}]`),
    ),
    http: raw.http === undefined ? undefined : http(raw.http, 'config.http'),
  };
}

export function loadConfig(path: string, env: NodeJS.ProcessEnv = process.env): KeeperConfig {
  let parsed: unknown;
  try {
    parsed = JSON.parse(readFileSync(path, 'utf8'));
  } catch (err) {
    throw new ConfigError(`cannot read ${path}: ${(err as Error).message}`);
  }
  return parseConfig(parsed, dirname(resolve(path)), env);
}
