import { setTimeout as sleep } from 'node:timers/promises';
import {
  type Address,
  type Hex,
  HttpRequestError,
  TimeoutError,
  type TransactionReceipt,
  WaitForTransactionReceiptTimeoutError,
  createPublicClient,
  createWalletClient,
  defineChain,
  erc20Abi,
  formatEther,
  formatLog,
  getAddress,
  hexToString,
  http,
  keccak256,
  pad,
  parseEther,
  parseEventLogs,
  parseUnits,
  sliceHex,
  toBytes,
  toHex,
  zeroAddress,
} from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import {
  SAFE_EVENT_BY_TOPIC,
  type SafeEventName,
  bytes32SymbolAbi,
  errorMessage,
  escapeHatchAbi,
  isContractError,
  pocketModuleAbi,
  pqGuardAbi,
  revertReason,
  safeAbi,
} from './abi.ts';
import type { Alert, Notifier } from './alerts.ts';
import type { KeeperConfig, PocketConfig, SafeConfig, Severity } from './config.ts';
import { duration, sameAddress, short, tokenAmount, type TokenInfo, until, utc } from './format.ts';
import type { FreezeRequest, InitiateRequest, RecoverRequest, RelayResult } from './relay.ts';
import {
  type Condition,
  type KeeperState,
  type Observed,
  type ObservedPocket,
  type SafeState,
  loadState,
  saveState,
} from './state.ts';

const RECEIPT_TIMEOUT_MS = 120_000;
/** Times a transaction that is not mined is re-sent at 1.5x the fees before the keeper gives up waiting for it. */
const SPEEDUPS = 3;
/** Consecutive failed passes before the keeper reports itself as failing. */
const FAILURES_BEFORE_ALERT = 3;
const SENTINEL: Address = '0x0000000000000000000000000000000000000001';
/** Safe's storage slots for its transaction guard, module guard (Safe 1.5) and fallback handler. */
const SLOT = {
  guard: keccak256(toBytes('guard_manager.guard.address')),
  moduleGuard: keccak256(toBytes('module_manager.module_guard.address')),
  fallbackHandler: keccak256(toBytes('fallback_manager.handler.address')),
};
/** Conditions about one pocket or token of a vault: they clear when that pocket or token is no longer watched. */
const SCOPED = new Set(['pocket-missing', 'pocket-unreadable', 'refill-failing', 'vault-low']);

export interface PocketView extends PocketConfig {
  /** False for pockets the keeper learned from PocketSet events. */
  configured: boolean;
  agent: Address;
  cap: bigint;
  token: Address;
  period: number;
  windowStart: number;
  toppedUp: bigint;
  frozen: boolean;
  /** Undefined, with `error` set, when the pocket's token cannot be read (paused, or not a token at all). */
  refillable?: bigint;
  /** The agent's balance of the pocket's token. */
  balance?: bigint;
  error?: string;
}

export interface HatchView {
  enabled: boolean;
  pqOwner: Address;
  delay: number;
  readyAt: number;
  nonce: bigint;
  pqOwnerIsOwner: boolean;
  /** The backup post-quantum key that can replace a lost PQOwner; the zero address when none is named. */
  backup: Address;
  /** readyAt of the pending recovery to the backup key; 0 when none is pending. */
  recoveryReadyAt: number;
  recoveryNonce: bigint;
}

export interface SafeView {
  config: SafeConfig;
  owners: Address[];
  threshold: number;
  modules: Address[];
  guard: Address;
  moduleGuard: Address;
  fallbackHandler: Address;
  frozen: boolean;
  freezeNonce: bigint;
  pocketsEnabled: boolean;
  hatch: HatchView;
  pockets: PocketView[];
  /** The Safe's balance of each token its pockets use; undefined when that token cannot be read. */
  vault: Map<Address, bigint | undefined>;
}

export interface Snapshot {
  block: bigint;
  time: number;
  safes: SafeView[];
  /** Vaults that could not be read at all, with the reason. */
  failed: { config: SafeConfig; error: string }[];
  keeperBalance?: bigint;
}

export interface Refill {
  safe: Address;
  pocket: Hex;
  amount: bigint;
  tx: Hex;
}

export interface TickReport {
  block: bigint;
  time: number;
  events: number;
  refills: Refill[];
  alerts: Alert[];
  /** True when the RPC answered with a block older than one already processed, and the pass did nothing. */
  skipped: boolean;
  /** Seconds until the next pass: the poll interval, or less when a pocket's window is about to reset. */
  nextTickIn: number;
}

export interface KeeperOptions {
  notifier: Notifier;
  /** Pays for refills and relays. Without it the keeper only watches. */
  privateKey?: Hex;
  /** How often viem polls for receipts, in milliseconds. */
  pollingInterval?: number;
  /** How long to wait for a transaction before re-sending it at higher fees (default two minutes). */
  receiptTimeoutMs?: number;
  /** Debug lines: sent transactions, retries, failed passes. */
  log?: (line: string) => void;
}

type PocketLog = ReturnType<typeof parseEventLogs<typeof pocketModuleAbi>>[number];
type HatchLog = ReturnType<typeof parseEventLogs<typeof escapeHatchAbi>>[number];
interface SafeLog {
  eventName: SafeEventName;
  address: Address;
  /** The event's single argument: an address, or the new threshold. */
  word: Hex;
  blockNumber: bigint;
  logIndex: number;
  transactionHash: Hex;
}
type VaultLog = PocketLog | HatchLog | SafeLog;
type AlertBody = { severity: Severity; message: string };
type Where = { safe: Address; block: bigint; at: number };
type Fees = { maxFeePerGas: bigint; maxPriorityFeePerGas: bigint };
/** A simulated contract call, ready to send. */
type SendRequest = object;

class StuckTransactionError extends Error {
  readonly tx: Hex;

  constructor(tx: Hex) {
    super(`transaction ${tx} is not getting mined, even at raised fees`);
    this.tx = tx;
  }
}

/** A timeout or HTTP failure on the way to the node: the pass is retried rather than the problem reported. */
function isTransportError(err: unknown): boolean {
  if (!(err instanceof Error) || !('walk' in err) || typeof err.walk !== 'function') return false;
  return err.walk((e: unknown) => e instanceof HttpRequestError || e instanceof TimeoutError) != null;
}

const bump = (fees: Fees): Fees => ({
  maxFeePerGas: (fees.maxFeePerGas * 3n) / 2n + 1n,
  maxPriorityFeePerGas: (fees.maxPriorityFeePerGas * 3n) / 2n + 1n,
});
const max = (a: bigint, b: bigint) => (a > b ? a : b);

function sorted(addresses: readonly Address[]): Address[] {
  return addresses.map((a) => getAddress(a)).sort((a, b) => (a.toLowerCase() < b.toLowerCase() ? -1 : 1));
}

function observePocket(pocket: PocketView): ObservedPocket {
  if (pocket.agent === zeroAddress) return { exists: false, frozen: false };
  return {
    exists: true,
    frozen: pocket.frozen,
    agent: pocket.agent,
    token: pocket.token,
    cap: pocket.cap.toString(),
    period: pocket.period,
  };
}

type Facts = Omit<Observed, 'reminded' | 'recoveryReminded'> & { recoveryReadyAt: number; backup: Address };

/** Marks, among a migration's or recovery's reminders, that its lapse has been reported. */
const LAPSE_REPORTED = -1;

/** What the keeper remembers of a vault, from a state read. */
function observe(view: SafeView): Facts {
  return {
    frozen: view.frozen,
    migrationReadyAt: view.hatch.readyAt,
    recoveryReadyAt: view.hatch.recoveryReadyAt,
    backup: view.hatch.backup,
    owners: sorted(view.owners),
    threshold: view.threshold,
    modules: sorted(view.modules),
    guard: view.guard,
    moduleGuard: view.moduleGuard,
    fallbackHandler: view.fallbackHandler,
    pockets: Object.fromEntries(view.pockets.map((p) => [p.id, observePocket(p)])),
  };
}

function connect(config: KeeperConfig, privateKey: Hex | undefined, pollingInterval: number) {
  const chain = defineChain({
    id: config.chainId,
    name: `chain ${config.chainId}`,
    nativeCurrency: { name: config.nativeSymbol, symbol: config.nativeSymbol, decimals: 18 },
    rpcUrls: { default: { http: [config.rpcUrl] } },
  });
  const transport = http(config.rpcUrl, { batch: { batchSize: 50 }, timeout: 20_000 });
  const client = createPublicClient({ chain, transport, pollingInterval });
  const account = privateKey === undefined ? undefined : privateKeyToAccount(privateKey);
  const wallet = account === undefined ? undefined : createWalletClient({ chain, transport, account, pollingInterval });
  return { client, account, wallet };
}

/** Runs the keeper's transactions one at a time, so nonces never collide; brakes jump the queue. */
class TxQueue {
  #busy = false;
  readonly #urgent: (() => void)[] = [];
  readonly #normal: (() => void)[] = [];

  async run<T>(task: () => Promise<T>, urgent = false): Promise<T> {
    if (this.#busy) await new Promise<void>((resolve) => (urgent ? this.#urgent : this.#normal).push(resolve));
    this.#busy = true;
    try {
      return await task();
    } finally {
      const next = this.#urgent.shift() ?? this.#normal.shift();
      if (next) next();
      else this.#busy = false;
    }
  }
}

/**
 * Keeps a set of vaults running and watched:
 *
 * - refills their agents' pockets when a refill would move at least `minRefill` (refill is permissionless, so the
 *   keeper needs gas but no authority);
 * - turns module and Safe events into alerts, and compares each vault's state with what the events said, which
 *   catches what they missed and what no event shows: a pending escape-hatch migration or recovery to the backup
 *   key (with reminders), an unarmed escape hatch, a vault that cannot fund its pockets, a failing refill, the
 *   keeper's own gas;
 * - relays freeze, escape-hatch and recovery signatures after simulating them, so bad or replayed ones cost
 *   nothing.
 *
 * Each vault has its own cursor in the state file. A vault the keeper sees for the first time is read silently up
 * to now and then reported as it stands; after that, events are reported as they come, and a restarted keeper
 * reports what happened while it was down, once.
 */
export class Keeper {
  readonly config: KeeperConfig;
  /** The account that pays for refills and relays; undefined when the keeper only watches. */
  readonly address?: Address;
  /** The last completed pass, with the wall-clock time it ended (ms), for /health. */
  lastTick?: { block: bigint; time: number; at: number };

  readonly #c: ReturnType<typeof connect>;
  readonly #notifier: Notifier;
  readonly #log: (line: string) => void;
  readonly #receiptTimeout: number;
  readonly #queue = new TxQueue();
  readonly #tokens = new Map<string, TokenInfo>();
  readonly #offsets: number[];
  /** Pockets whose refill reverted on chain wait before the next attempt, so one cannot drain the keeper's gas. */
  readonly #backoff = new Map<string, { until: number; delay: number }>();
  /** Identical relay requests in flight share one answer. */
  readonly #relaying = new Map<string, Promise<RelayResult>>();
  /** The keeper's transaction that was not mined even at raised fees; the next transaction deals with it first. */
  #stuck?: Fees & { nonce: number; gas: bigint; urgent: boolean; request: SendRequest; slot?: string; tx: Hex };
  #state: KeeperState;
  #chunk: number;
  #alerts: Alert[] = [];
  #last?: Snapshot;
  #failures = 0;

  private constructor(config: KeeperConfig, options: KeeperOptions) {
    this.config = config;
    this.#c = connect(config, options.privateKey, options.pollingInterval ?? 1000);
    this.address = this.#c.account?.address;
    this.#notifier = options.notifier;
    this.#log = options.log ?? (() => {});
    this.#receiptTimeout = options.receiptTimeoutMs ?? RECEIPT_TIMEOUT_MS;
    this.#offsets = [...new Set([...config.reminders, 0])].sort((a, b) => b - a);
    this.#state = { version: 1, chainId: config.chainId, safes: {}, conditions: {} };
    this.#chunk = config.logChunk;
  }

  /** Connects, checks the config against the chain and loads the saved state. */
  static async create(config: KeeperConfig, options: KeeperOptions): Promise<Keeper> {
    const keeper = new Keeper(config, options);
    await keeper.#init();
    return keeper;
  }

  /** Problems currently reported, by key. */
  get conditions(): Readonly<Record<string, Condition>> {
    return this.#state.conditions;
  }

  async #init(): Promise<void> {
    const { client } = this.#c;
    const chainId = await client.getChainId();
    if (chainId !== this.config.chainId) {
      throw new Error(`the RPC serves chain ${chainId}, but the config names chain ${this.config.chainId}`);
    }
    const contracts: [string, Address][] = [
      ['config.pocketModule', this.config.pocketModule],
      ['config.escapeHatch', this.config.escapeHatch],
      ...(this.config.pqGuard ? [['config.pqGuard', this.config.pqGuard] as [string, Address]] : []),
      ...this.config.safes.map((s, i): [string, Address] => [`config.safes[${i}]`, s.address]),
    ];
    await Promise.all(
      contracts.map(async ([name, address]) => {
        const code = await client.getCode({ address });
        if (code === undefined || code === '0x') throw new Error(`${name}: ${address} has no code on chain ${chainId}`);
      }),
    );
    if (this.config.pqGuard) {
      // A guard bound to another escape hatch finds no PQOwner and lets every transaction through.
      const hatch = await client
        .readContract({ address: this.config.pqGuard, abi: pqGuardAbi, functionName: 'escapeHatch' })
        .catch((err: unknown) => {
          if (isContractError(err)) return undefined;
          throw err;
        });
      if (hatch === undefined || !sameAddress(hatch, this.config.escapeHatch)) {
        throw new Error(
          `config.pqGuard: ${this.config.pqGuard} is not a PQGuard for the escape hatch ${this.config.escapeHatch}` +
            (hatch ? ` (it reads ${hatch})` : ''),
        );
      }
    }
    await Promise.all(
      this.config.safes.map(async (s, i) => {
        try {
          await client.readContract({ address: s.address, abi: safeAbi, functionName: 'getThreshold' });
        } catch (err) {
          if (!isContractError(err)) throw err;
          throw new Error(`config.safes[${i}]: ${s.address} is not a Safe`);
        }
      }),
    );

    this.#state = loadState(this.config.stateFile, chainId);
    // Forget vaults that left the config, with their conditions.
    const watched = new Set<string>(this.config.safes.map((s) => s.address));
    for (const address of Object.keys(this.#state.safes)) {
      if (!watched.has(address)) delete this.#state.safes[address];
    }
    for (const key of Object.keys(this.#state.conditions)) {
      const subject = key.split(':')[1];
      if (subject?.startsWith('0x') && !watched.has(subject)) delete this.#state.conditions[key];
    }
  }

  // -----------------------------------------------------------------------------------------------------------
  // The loop
  // -----------------------------------------------------------------------------------------------------------

  /** Passes until `signal` aborts. A failing pass is retried; three in a row raise a critical alert. */
  async run(signal: AbortSignal): Promise<void> {
    while (!signal.aborted) {
      let wait = this.config.pollSeconds;
      try {
        wait = (await this.tick()).nextTickIn;
        this.#failures = 0;
        if (this.#resolve('keeper-failing', undefined, () => 'The keeper completes its checks again.')) this.#save();
      } catch (err) {
        this.#failures++;
        this.#log(`pass failed (${this.#failures} in a row): ${errorMessage(err)}`);
        if (this.#failures >= FAILURES_BEFORE_ALERT) {
          const raised = this.#raise('keeper-failing', undefined, () => ({
            severity: 'critical',
            kind: 'keeper-failing',
            message: `The keeper cannot complete its checks (${this.#failures} attempts in a row): ${errorMessage(err)}. Refills and alerts are paused until it recovers.`,
          }));
          if (raised) this.#save();
        }
      }
      try {
        await sleep(wait * 1000, undefined, { signal });
      } catch {
        return; // aborted
      }
    }
  }

  /** One pass: the vaults' state, their events since the last pass, the checks, then refills. */
  async tick(): Promise<TickReport> {
    this.#alerts = [];
    const { client } = this.#c;
    const head = await client.getBlockNumber({ cacheTime: 0 }); // viem caches it otherwise
    const confirmations = BigInt(this.config.confirmations);
    const target = head > confirmations ? head - confirmations : 0n;
    const ahead = this.config.safes
      .map((s) => this.#safeState(s.address).cursor)
      .find((cursor) => cursor !== undefined && BigInt(cursor) > target);
    if (ahead !== undefined) {
      // A load-balanced RPC can answer from a node a few blocks behind. Its state would be older than events
      // already reported, and comparing the two would report changes that never happened: wait for it instead.
      this.#log(`the RPC is at block ${target}, behind block ${ahead} already processed: skipping this pass`);
      const time = this.lastTick?.time ?? 0;
      return {
        block: target,
        time,
        events: 0,
        refills: [],
        alerts: [],
        skipped: true,
        nextTickIn: Math.min(2, this.config.pollSeconds),
      };
    }
    const time = Number((await client.getBlock({ blockNumber: target })).timestamp);

    // The state is read before the events so that their messages can name a vault's PQOwner and agents; both
    // describe block `target`.
    let snapshot = await this.#read(target, time);
    this.#last = snapshot;
    const known = this.#discoveredIds();
    const events = await this.#scanAll(target, time);
    if (this.#discoveredIds() !== known) {
      snapshot = await this.#read(target, time);
      this.#last = snapshot;
    }

    await this.#check(snapshot);
    this.#save();
    const refills = await this.#refillAll(snapshot);
    this.#save();
    this.lastTick = { block: target, time, at: Date.now() };
    return {
      block: target,
      time,
      events,
      refills,
      alerts: this.#alerts,
      skipped: false,
      nextTickIn: this.#nextTickIn(snapshot),
    };
  }

  /** The vaults' current state, for `status`. */
  async status(): Promise<Snapshot> {
    const block = await this.#c.client.getBlock();
    return this.#read(block.number, Number(block.timestamp));
  }

  /** For uptime monitors: ok while passes complete and alerts can be delivered. */
  health(): {
    ok: boolean;
    chainId: number;
    keeper: Address | null;
    alerting: boolean;
    lastTick: { block: string; time: number } | null;
  } {
    const ticking =
      this.lastTick !== undefined && Date.now() - this.lastTick.at < (3 * this.config.pollSeconds + 60) * 1000;
    const alerting = this.#notifier.healthy?.() ?? true;
    return {
      ok: ticking && alerting,
      chainId: this.config.chainId,
      keeper: this.address ?? null,
      alerting,
      lastTick: this.lastTick ? { block: this.lastTick.block.toString(), time: this.lastTick.time } : null,
    };
  }

  /**
   * Symbol and decimals of a pocket token (the zero address is the native coin). Each is read on its own, so a
   * token whose symbol is bytes32 or missing still gets its decimals; a token without decimals() is counted in
   * base units. What the contract answers is cached; a transport failure is thrown, and the pass retried.
   */
  async token(address: Address): Promise<TokenInfo> {
    const key = address.toLowerCase();
    const hit = this.#tokens.get(key);
    if (hit) return hit;
    let info: TokenInfo;
    if (address === zeroAddress) {
      info = { symbol: this.config.nativeSymbol, decimals: 18 };
    } else {
      const { client } = this.#c;
      const decimals = await this.#contractCall(() =>
        client.readContract({ address, abi: erc20Abi, functionName: 'decimals' }),
      );
      let symbol = await this.#contractCall(() => client.readContract({ address, abi: erc20Abi, functionName: 'symbol' }));
      if (symbol === undefined) {
        const raw = await this.#contractCall(() =>
          client.readContract({ address, abi: bytes32SymbolAbi, functionName: 'symbol' }),
        );
        symbol = raw === undefined ? undefined : hexToString(raw, { size: 32 }) || undefined;
      }
      info = { symbol: symbol ?? short(address), decimals: decimals ?? 0 };
    }
    this.#tokens.set(key, info);
    return info;
  }

  async #contractCall<T>(call: () => Promise<T>): Promise<T | undefined> {
    try {
      return await call();
    } catch (err) {
      if (isContractError(err)) return undefined;
      throw err;
    }
  }

  // -----------------------------------------------------------------------------------------------------------
  // Relaying
  // -----------------------------------------------------------------------------------------------------------

  /**
   * Submits a guardian's freeze signature. Skips vaults that are already frozen, where a replayed signature would
   * only burn the keeper's gas, and simulates first, so an invalid signature costs one RPC call and never waits in
   * the transaction queue.
   */
  relayFreeze(request: FreezeRequest): Promise<RelayResult> {
    const key = `freeze:${request.safe}:${request.guardian}:${request.deadline}:${keccak256(request.signature)}`;
    return this.#once(key, async () => {
      const safe = this.#watched(request.safe);
      if (!safe) return { status: 'rejected', reason: 'this keeper does not watch that Safe' };
      const { client, account } = this.#signer();
      const module = this.config.pocketModule;
      const slot = `freeze:${safe.address}`;
      const frozen = () =>
        client.readContract({ address: module, abi: pocketModuleAbi, functionName: 'safeFrozen', args: [safe.address] });

      const pending = await this.#stillPending(slot);
      if (pending) return { status: 'pending', tx: pending };
      if (await frozen()) return { status: 'already-frozen' };
      let simulated;
      try {
        simulated = await client.simulateContract({
          account,
          address: module,
          abi: pocketModuleAbi,
          functionName: 'freezeBySig',
          args: [safe.address, request.guardian, request.deadline, request.signature],
        });
      } catch (err) {
        const reason = revertReason(err);
        if (reason !== undefined) return { status: 'rejected', reason };
        throw err;
      }
      return this.#queue.run(async (): Promise<RelayResult> => {
        if (await frozen()) return { status: 'already-frozen' }; // another freeze landed while this one waited
        return this.#relay(simulated.request, slot, `freeze of ${safe.label}`);
      }, true);
    });
  }

  /** Submits the PQOwner's signature that starts the escape-hatch migration, after simulating it. */
  relayInitiate(request: InitiateRequest): Promise<RelayResult> {
    const key = `initiate:${request.safe}:${request.deadline}:${keccak256(request.signature)}`;
    return this.#once(key, async () => {
      const safe = this.#watched(request.safe);
      if (!safe) return { status: 'rejected', reason: 'this keeper does not watch that Safe' };
      const { client, account } = this.#signer();
      const module = this.config.escapeHatch;
      const slot = `initiate:${safe.address}`;
      const readyAt = () => this.#liveReadyAt(client, safe.address, 'migration');

      const pending = await this.#stillPending(slot);
      if (pending) return { status: 'pending', tx: pending };
      const ready = await readyAt();
      if (ready !== 0n) return { status: 'already-pending', readyAt: Number(ready) };
      let simulated;
      try {
        simulated = await client.simulateContract({
          account,
          address: module,
          abi: escapeHatchAbi,
          functionName: 'initiate',
          args: [safe.address, request.deadline, request.signature],
        });
      } catch (err) {
        const reason = revertReason(err);
        if (reason !== undefined) return { status: 'rejected', reason };
        throw err;
      }
      return this.#queue.run(async (): Promise<RelayResult> => {
        const now = await readyAt();
        if (now !== 0n) return { status: 'already-pending', readyAt: Number(now) };
        return this.#relay(simulated.request, slot, `escape-hatch start of ${safe.label}`);
      }, true);
    });
  }

  /** Submits the backup key's signature that starts a recovery to it, after simulating it. */
  relayRecover(request: RecoverRequest): Promise<RelayResult> {
    const key = `recover:${request.safe}:${request.deadline}:${keccak256(request.signature)}`;
    return this.#once(key, async () => {
      const safe = this.#watched(request.safe);
      if (!safe) return { status: 'rejected', reason: 'this keeper does not watch that Safe' };
      const { client, account } = this.#signer();
      const module = this.config.escapeHatch;
      const slot = `recover:${safe.address}`;
      const readyAt = () => this.#liveReadyAt(client, safe.address, 'recovery');

      const pending = await this.#stillPending(slot);
      if (pending) return { status: 'pending', tx: pending };
      const ready = await readyAt();
      if (ready !== 0n) return { status: 'already-pending', readyAt: Number(ready) };
      let simulated;
      try {
        simulated = await client.simulateContract({
          account,
          address: module,
          abi: escapeHatchAbi,
          functionName: 'initiateRecovery',
          args: [safe.address, request.deadline, request.signature],
        });
      } catch (err) {
        const reason = revertReason(err);
        if (reason !== undefined) return { status: 'rejected', reason };
        throw err;
      }
      return this.#queue.run(async (): Promise<RelayResult> => {
        const now = await readyAt();
        if (now !== 0n) return { status: 'already-pending', readyAt: Number(now) };
        return this.#relay(simulated.request, slot, `recovery start of ${safe.label}`);
      }, true);
    });
  }

  /**
   * readyAt of the vault's pending migration or recovery, or 0n when there is none: one that lapsed (not executed
   * within the delay after readyAt) counts as none, as on chain, so a new start can be relayed. Judged by the latest
   * block's time: a start that lapses only with the next block still counts as pending here, and a restart is relayed
   * once a block past the lapse exists (on a chain that mines on demand, such as anvil, after the next transaction).
   */
  async #liveReadyAt(client: ReturnType<typeof connect>['client'], safe: Address, which: 'migration' | 'recovery'): Promise<bigint> {
    const module = this.config.escapeHatch;
    const [config, recovery, block] = await Promise.all([
      client.readContract({ address: module, abi: escapeHatchAbi, functionName: 'configs', args: [safe] }),
      client.readContract({ address: module, abi: escapeHatchAbi, functionName: 'recoveries', args: [safe] }),
      client.getBlock(),
    ]);
    const readyAt = which === 'migration' ? config[2] : recovery[1];
    return readyAt !== 0n && block.timestamp <= readyAt + BigInt(config[1]) ? readyAt : 0n;
  }

  #once(key: string, run: () => Promise<RelayResult>): Promise<RelayResult> {
    const inFlight = this.#relaying.get(key);
    if (inFlight) return inFlight;
    const answer = run().finally(() => this.#relaying.delete(key));
    this.#relaying.set(key, answer);
    return answer;
  }

  async #relay(request: SendRequest, slot: string, what: string): Promise<RelayResult> {
    try {
      const { tx, receipt } = await this.#transact(request, true, slot);
      this.#log(`relayed ${what}: ${tx}`);
      if (receipt.status !== 'success') return { status: 'rejected', reason: `transaction ${tx} reverted on chain` };
      return { status: 'sent', tx, gasUsed: receipt.gasUsed };
    } catch (err) {
      if (err instanceof StuckTransactionError) return { status: 'pending', tx: err.tx };
      const reason = revertReason(err); // the state changed between the simulation and the send
      if (reason !== undefined) return { status: 'rejected', reason };
      throw err;
    }
  }

  /** The relayed transaction of this kind and vault that is still waiting to be mined, if there is one. */
  async #stillPending(slot: string): Promise<Hex | undefined> {
    const stuck = this.#stuck;
    if (stuck?.slot !== slot) return undefined;
    const { client, account } = this.#signer();
    const mined = await client.getTransactionCount({ address: account.address, blockTag: 'latest' });
    if (mined > stuck.nonce) {
      this.#stuck = undefined;
      return undefined;
    }
    return stuck.tx;
  }

  #signer() {
    const { client, wallet, account } = this.#c;
    if (wallet === undefined || account === undefined) {
      throw new Error('the keeper has no KEEPER_PRIVATE_KEY, so it only watches');
    }
    return { client, wallet, account };
  }

  /**
   * Sends a transaction and waits for it, re-sending it at higher fees while it is not mined. One still not mined
   * after that keeps its nonce: the next transaction takes it over at higher fees, except when the stuck one is
   * urgent (a brake), which is then re-sent first, so a brake is never dropped.
   */
  async #transact(
    request: SendRequest,
    urgent: boolean,
    slot?: string,
  ): Promise<{ tx: Hex; receipt: TransactionReceipt }> {
    const { client, account } = this.#signer();
    let nonce: number | undefined;
    let floor: Fees | undefined;
    const stuck = this.#stuck;
    if (stuck) {
      const mined = await client.getTransactionCount({ address: account.address, blockTag: 'latest' });
      if (mined > stuck.nonce) {
        this.#stuck = undefined;
      } else if (stuck.urgent) {
        this.#log(`re-sending the stuck urgent transaction ${stuck.tx} before anything else`);
        await this.#send(stuck.request, stuck.nonce, bump(stuck), stuck.gas, true, stuck.slot);
        this.#stuck = undefined;
      } else {
        nonce = stuck.nonce;
        floor = bump(stuck);
      }
    }
    nonce ??= await client.getTransactionCount({ address: account.address, blockTag: 'pending' });
    // Estimated once, against the latest block, with room to spare: a re-send must not be estimated again while
    // its first send is pending, since some nodes estimate on top of the pending state, where a freeze has already
    // happened and costs less gas than it will when the replacement executes.
    const gas = ((await client.estimateContractGas({ ...request, account, blockTag: 'latest' } as unknown as Parameters<
      typeof client.estimateContractGas
    >[0])) * 6n) / 5n;
    const estimate = await client.estimateFeesPerGas();
    const boost = urgent ? 2n : 1n;
    const fees = {
      maxFeePerGas: max(estimate.maxFeePerGas * boost, floor?.maxFeePerGas ?? 0n),
      maxPriorityFeePerGas: max(estimate.maxPriorityFeePerGas * boost, floor?.maxPriorityFeePerGas ?? 0n),
    };
    try {
      const sent = await this.#send(request, nonce, fees, gas, urgent, slot);
      this.#stuck = undefined;
      return sent;
    } catch (err) {
      if (floor !== undefined && !(err instanceof StuckTransactionError)) {
        // The stuck transaction was mined after all and took the nonce: send this one afresh.
        const mined = await client.getTransactionCount({ address: account.address, blockTag: 'latest' });
        if (mined > nonce) {
          this.#stuck = undefined;
          return this.#transact(request, urgent, slot);
        }
      }
      throw err;
    }
  }

  /** Sends at a fixed nonce and gas limit and waits, re-sending at 1.5x the fees while the transaction is not mined. */
  async #send(
    request: SendRequest,
    nonce: number,
    fees: Fees,
    gas: bigint,
    urgent: boolean,
    slot?: string,
  ): Promise<{ tx: Hex; receipt: TransactionReceipt }> {
    const { client, wallet } = this.#signer();
    let current = fees;
    let tx: Hex | undefined;
    for (let attempt = 0; ; attempt++) {
      try {
        tx = await wallet.writeContract({ ...request, nonce, gas, ...current } as unknown as Parameters<
          typeof wallet.writeContract
        >[0]);
      } catch (err) {
        if (tx === undefined) throw err;
        // The previous send was mined meanwhile ("nonce too low"), or the node kept it: wait for that one.
        this.#log(`re-sending ${tx} failed (${errorMessage(err)}); waiting for it instead`);
      }
      try {
        // viem resolves with the receipt of an earlier send of this nonce too, if that is the one mined.
        const receipt = await client.waitForTransactionReceipt({ hash: tx, timeout: this.#receiptTimeout });
        return { tx: receipt.transactionHash, receipt };
      } catch (err) {
        if (!(err instanceof WaitForTransactionReceiptTimeoutError)) throw err;
        if (attempt >= SPEEDUPS) {
          this.#stuck = { ...current, nonce, gas, urgent, request, slot, tx };
          throw new StuckTransactionError(tx);
        }
        current = bump(current);
        this.#log(`${tx} is not mined after ${this.#receiptTimeout / 1000}s: re-sending it at 1.5x the fees`);
      }
    }
  }

  // -----------------------------------------------------------------------------------------------------------
  // Reading
  // -----------------------------------------------------------------------------------------------------------

  /**
   * Reads every vault at one block. A vault or pocket whose contracts refuse a call (a paused token, say) is set
   * aside with the reason, and the others are read as usual; a transport failure fails the whole pass.
   */
  async #read(blockNumber: bigint, time: number): Promise<Snapshot> {
    const { client } = this.#c;
    const reads = await Promise.all(
      this.config.safes.map(async (config) => {
        try {
          return { view: await this.#readSafe(config, blockNumber) };
        } catch (err) {
          if (!isContractError(err)) throw err;
          return { failure: { config, error: errorMessage(err) } };
        }
      }),
    );
    const keeperBalance =
      this.address === undefined ? undefined : await client.getBalance({ address: this.address, blockNumber });
    return {
      block: blockNumber,
      time,
      safes: reads.flatMap((r) => (r.view ? [r.view] : [])),
      failed: reads.flatMap((r) => (r.failure ? [r.failure] : [])),
      keeperBalance,
    };
  }

  async #readSafe(config: SafeConfig, blockNumber: bigint): Promise<SafeView> {
    const { client } = this.#c;
    const { pocketModule, escapeHatch } = this.config;
    const safe = config.address;
    const slot = async (position: Hex) =>
      getAddress(sliceHex((await client.getStorageAt({ address: safe, slot: position, blockNumber })) ?? pad('0x0'), 12));
    const [owners, threshold, modules, guard, moduleGuard, fallbackHandler, frozen, freezeNonce, pocketsOn, hatchOn, hatch, recovery] =
      await Promise.all([
        client.readContract({ address: safe, abi: safeAbi, functionName: 'getOwners', blockNumber }),
        client.readContract({ address: safe, abi: safeAbi, functionName: 'getThreshold', blockNumber }),
        client.readContract({
          address: safe,
          abi: safeAbi,
          functionName: 'getModulesPaginated',
          args: [SENTINEL, 100n],
          blockNumber,
        }),
        slot(SLOT.guard),
        slot(SLOT.moduleGuard),
        slot(SLOT.fallbackHandler),
        client.readContract({ address: pocketModule, abi: pocketModuleAbi, functionName: 'safeFrozen', args: [safe], blockNumber }),
        client.readContract({ address: pocketModule, abi: pocketModuleAbi, functionName: 'freezeNonce', args: [safe], blockNumber }),
        client.readContract({ address: safe, abi: safeAbi, functionName: 'isModuleEnabled', args: [pocketModule], blockNumber }),
        client.readContract({ address: safe, abi: safeAbi, functionName: 'isModuleEnabled', args: [escapeHatch], blockNumber }),
        client.readContract({ address: escapeHatch, abi: escapeHatchAbi, functionName: 'configs', args: [safe], blockNumber }),
        client.readContract({ address: escapeHatch, abi: escapeHatchAbi, functionName: 'recoveries', args: [safe], blockNumber }),
      ]);
    const pockets = await Promise.all(this.#pockets(config).map((p) => this.#readPocket(safe, p, blockNumber)));
    const tokens = [...new Set(pockets.filter((p) => p.agent !== zeroAddress).map((p) => p.token))];
    const balances = await Promise.all(
      tokens.map((token) => this.#contractCall(() => this.#balanceOf(token, safe, blockNumber))),
    );
    const [pqOwner, delay, readyAt, nonce] = hatch;
    const [backup, recoveryReadyAt, recoveryNonce] = recovery;
    return {
      config,
      owners: [...owners],
      threshold: Number(threshold),
      modules: [...modules[0]],
      guard,
      moduleGuard,
      fallbackHandler,
      frozen,
      freezeNonce,
      pocketsEnabled: pocketsOn,
      hatch: {
        enabled: hatchOn,
        pqOwner,
        delay,
        readyAt: Number(readyAt),
        nonce,
        pqOwnerIsOwner: pqOwner !== zeroAddress && owners.some((o) => sameAddress(o, pqOwner)),
        backup,
        recoveryReadyAt: Number(recoveryReadyAt),
        recoveryNonce,
      },
      pockets,
      vault: new Map(tokens.map((token, i) => [token, balances[i]])),
    };
  }

  async #readPocket(
    safe: Address,
    pocket: PocketConfig & { configured: boolean },
    blockNumber: bigint,
  ): Promise<PocketView> {
    const { client } = this.#c;
    const module = this.config.pocketModule;
    const args = [safe, pocket.id] as const;
    const p = await client.readContract({ address: module, abi: pocketModuleAbi, functionName: 'getPocket', args, blockNumber });
    const view: PocketView = {
      ...pocket,
      agent: p.agent,
      cap: p.cap,
      token: p.token,
      period: p.period,
      windowStart: Number(p.windowStart),
      toppedUp: p.toppedUp,
      frozen: p.frozen,
    };
    if (p.agent === zeroAddress) return { ...view, refillable: 0n, balance: 0n };
    try {
      // Both read the token: a paused or broken token makes them revert.
      const [refillable, balance] = await Promise.all([
        client.readContract({ address: module, abi: pocketModuleAbi, functionName: 'refillable', args, blockNumber }),
        this.#balanceOf(p.token, p.agent, blockNumber),
      ]);
      return { ...view, refillable, balance };
    } catch (err) {
      if (!isContractError(err)) throw err;
      return { ...view, error: errorMessage(err) };
    }
  }

  async #balanceOf(token: Address, holder: Address, blockNumber: bigint): Promise<bigint> {
    const { client } = this.#c;
    if (token === zeroAddress) return client.getBalance({ address: holder, blockNumber });
    return client.readContract({ address: token, abi: erc20Abi, functionName: 'balanceOf', args: [holder], blockNumber });
  }

  // -----------------------------------------------------------------------------------------------------------
  // Events
  // -----------------------------------------------------------------------------------------------------------

  /** Scans each vault from its own cursor; vaults that start at the same block are scanned together. */
  async #scanAll(target: bigint, now: number): Promise<number> {
    const groups = new Map<bigint, SafeConfig[]>();
    for (const safe of this.config.safes) {
      const state = this.#safeState(safe.address);
      const from =
        state.cursor !== undefined ? BigInt(state.cursor) + 1n : (safe.fromBlock ?? this.config.fromBlock ?? target + 1n);
      if (from > target) {
        state.cursor ??= target.toString();
        continue;
      }
      const group = groups.get(from);
      if (group) group.push(safe);
      else groups.set(from, [safe]);
    }
    let count = 0;
    for (const [from, safes] of groups) count += await this.#scan(from, target, now, safes);
    return count;
  }

  async #scan(from: bigint, to: bigint, now: number, safes: SafeConfig[]): Promise<number> {
    let count = 0;
    let start = from;
    let failures = 0;
    while (start <= to) {
      const span = BigInt(this.#chunk);
      const end = start + span - 1n < to ? start + span - 1n : to;
      let logs: VaultLog[];
      try {
        logs = await this.#logs(start, end, safes);
      } catch (err) {
        // Providers cap eth_getLogs ranges, each with its own message: halve the range a few times, then leave the
        // rest to the next pass. Every success doubles it back toward the configured size.
        if (end > start && ++failures <= 6) {
          this.#chunk = Math.max(1, Math.floor(this.#chunk / 2));
          this.#log(`eth_getLogs failed for blocks ${start}-${end}, retrying ${this.#chunk} at a time: ${errorMessage(err)}`);
          continue;
        }
        throw err;
      }
      failures = 0;
      for (const log of logs) await this.#onEvent(log, now);
      count += logs.length;
      for (const safe of safes) this.#safeState(safe.address).cursor = end.toString();
      this.#save();
      this.#chunk = Math.min(this.config.logChunk, this.#chunk * 2);
      start = end + 1n;
    }
    return count;
  }

  async #logs(fromBlock: bigint, toBlock: bigint, safes: SafeConfig[]): Promise<VaultLog[]> {
    const { client } = this.#c;
    const { pocketModule, escapeHatch } = this.config;
    const range = { fromBlock: toHex(fromBlock), toBlock: toHex(toBlock) };
    const addresses = safes.map((s) => s.address);
    // Every module event has the Safe as its first indexed argument.
    const safeTopics = addresses.map((a) => pad(a.toLowerCase() as Hex, { size: 32 }));
    const [moduleLogs, safeLogs] = await Promise.all([
      client.request({
        method: 'eth_getLogs',
        params: [{ ...range, address: [pocketModule, escapeHatch], topics: [null, safeTopics] }],
      }),
      client.request({
        method: 'eth_getLogs',
        params: [{ ...range, address: addresses, topics: [[...SAFE_EVENT_BY_TOPIC.keys()]] }],
      }),
    ]);
    const formatted = moduleLogs.map((log) => formatLog(log));
    const pocketLogs = parseEventLogs({
      abi: pocketModuleAbi,
      logs: formatted.filter((l) => sameAddress(l.address, pocketModule)),
    });
    const hatchLogs = parseEventLogs({
      abi: escapeHatchAbi,
      logs: formatted.filter((l) => sameAddress(l.address, escapeHatch)),
    });
    const vaultLogs: SafeLog[] = [];
    for (const raw of safeLogs) {
      const log = formatLog(raw);
      const eventName = SAFE_EVENT_BY_TOPIC.get(log.topics[0] as Hex);
      const word = log.topics[1] ?? (log.data.length >= 66 ? sliceHex(log.data, 0, 32) : undefined);
      if (eventName === undefined || word === undefined || log.blockNumber === null || log.transactionHash === null) continue;
      vaultLogs.push({
        eventName,
        address: getAddress(log.address),
        word,
        blockNumber: log.blockNumber,
        logIndex: log.logIndex ?? 0,
        transactionHash: log.transactionHash,
      });
    }
    const all: VaultLog[] = [...pocketLogs, ...hatchLogs, ...vaultLogs];
    return all.sort((a, b) =>
      a.blockNumber === b.blockNumber ? a.logIndex - b.logIndex : a.blockNumber < b.blockNumber ? -1 : 1,
    );
  }

  async #onEvent(log: VaultLog, now: number): Promise<void> {
    const safe = this.#watched('word' in log ? log.address : log.args.safe);
    if (!safe) return;
    const state = this.#safeState(safe.address);
    // Until a vault has been read once, its events only teach the keeper its pockets; the first read reports it.
    const observed = state.observed;
    const S = safe.label;
    let alert: AlertBody | undefined;

    switch (log.eventName) {
      case 'PocketSet': {
        const { id, agent, token, cap, period } = log.args;
        const before = observed?.pockets[id];
        this.#discover(safe, id);
        if (observed) {
          observed.pockets[id] = { exists: true, frozen: before?.frozen ?? false, agent, token, cap: cap.toString(), period };
        }
        const amount = tokenAmount(cap, await this.token(token));
        alert = {
          severity: 'warn',
          message: `${S}: pocket ${this.#pocketLabel(safe, id)} ${before?.exists ? 'changed' : 'created'}: agent ${short(agent)} may hold up to ${amount} and receive at most that per ${duration(period)}.`,
        };
        break;
      }
      case 'PocketRemoved': {
        const { id } = log.args;
        state.discovered = state.discovered.filter((d) => d !== id);
        if (observed) observed.pockets[id] = { exists: false, frozen: false };
        alert = { severity: 'info', message: `${S}: pocket ${this.#pocketLabel(safe, id)} removed.` };
        break;
      }
      case 'GuardianSet': {
        const { guardian, enabled } = log.args;
        alert = {
          severity: 'warn',
          message: enabled
            ? `${S}: guardian ${short(guardian)} added: it can freeze every pocket.`
            : `${S}: guardian ${short(guardian)} removed.`,
        };
        break;
      }
      case 'Refilled': {
        if (!observed) break; // a silent event needs no amount
        const { id, agent, amount } = log.args;
        const shown = await this.#amountAt(safe, id, amount, log.blockNumber);
        alert = { severity: 'info', message: `${S}: pocket ${this.#pocketLabel(safe, id)} topped up with ${shown} (agent ${short(agent)}).` };
        break;
      }
      case 'SafeFrozen': {
        // A repeated freeze changes nothing. Reporting each one would let anyone holding a guardian's signature,
        // valid until the next unfreeze, flood the alerts.
        if (observed?.frozen) break;
        if (observed) observed.frozen = true;
        alert = {
          severity: 'warn',
          message: `${S}: every pocket frozen by ${this.#name(log.args.by, safe, 'guardian ')}. Agents keep only what their pockets hold; unfreezing needs a Safe transaction.`,
        };
        break;
      }
      case 'SafeUnfrozen': {
        const wasFrozen = observed?.frozen ?? true;
        if (observed) observed.frozen = false;
        alert = wasFrozen
          ? { severity: 'warn', message: `${S}: pockets unfrozen by a Safe transaction; refills resume.` }
          : {
              severity: 'warn',
              message: `${S}: the freeze nonce was bumped by a Safe transaction: freeze signatures made before, pre-signed brakes included, no longer work.`,
            };
        break;
      }
      case 'PocketFrozen': {
        const { id, by } = log.args;
        // An agent can freeze its own pocket again and again: report the first time only.
        if (observed?.pockets[id]?.frozen) break;
        if (observed) observed.pockets[id] = { ...(observed.pockets[id] ?? { exists: true }), frozen: true };
        const agent = this.#last?.safes
          .find((v) => v.config.address === safe.address)
          ?.pockets.find((p) => p.id === id)?.agent;
        const who = sameAddress(by, agent) ? `its own agent (${short(by)})` : this.#name(by, safe, 'guardian ');
        alert = { severity: 'warn', message: `${S}: pocket ${this.#pocketLabel(safe, id)} frozen by ${who}.` };
        break;
      }
      case 'PocketUnfrozen': {
        const { id } = log.args;
        const before = observed?.pockets[id];
        if (before && !before.frozen) break;
        if (observed) observed.pockets[id] = { ...(before ?? { exists: true }), frozen: false };
        alert = { severity: 'warn', message: `${S}: pocket ${this.#pocketLabel(safe, id)} unfrozen by a Safe transaction.` };
        break;
      }
      case 'Configured': {
        const { pqOwner, delay } = log.args;
        if (observed) Object.assign(observed, { migrationReadyAt: 0, reminded: [] });
        alert = {
          severity: 'warn',
          message: `${S}: escape hatch configured: PQOwner ${short(pqOwner)}, delay ${duration(delay)}. Escape-hatch and recovery starts signed before no longer work.`,
        };
        break;
      }
      case 'Initiated': {
        const readyAt = Number(log.args.readyAt);
        if (observed) Object.assign(observed, { migrationReadyAt: readyAt, reminded: this.#passedReminders(readyAt, now) });
        alert = {
          severity: 'critical',
          message: `${S}: ESCAPE HATCH STARTED. From ${utc(readyAt)} (${until(readyAt, now)}) anyone can remove every owner except the PQOwner. If you did not start it, cancel it with both keys and rotate the post-quantum key.`,
        };
        break;
      }
      case 'Cancelled': {
        if (observed) Object.assign(observed, { migrationReadyAt: 0, reminded: [] });
        alert = { severity: 'warn', message: `${S}: the escape-hatch migration was cancelled.` };
        break;
      }
      case 'Executed': {
        if (observed) Object.assign(observed, { migrationReadyAt: 0, reminded: [] });
        alert = {
          severity: 'critical',
          message: `${S}: escape hatch executed: PQOwner ${short(log.args.pqOwner)} is now the only owner, with threshold 1.`,
        };
        break;
      }
      case 'BackupSet': {
        const { backup } = log.args;
        if (observed) observed.backup = backup;
        alert =
          backup === zeroAddress
            ? { severity: 'warn', message: `${S}: the backup post-quantum key was removed: losing the PQOwner's key would now lock the vault.` }
            : {
                severity: 'warn',
                message: `${S}: backup post-quantum key set to ${short(backup)}: after the escape hatch's delay it can replace a lost PQOwner. Keep it offline. Recovery starts signed before no longer work.`,
              };
        break;
      }
      case 'RecoveryInitiated': {
        const readyAt = Number(log.args.readyAt);
        if (observed) Object.assign(observed, { recoveryReadyAt: readyAt, recoveryReminded: this.#passedReminders(readyAt, now) });
        alert = { severity: 'critical', message: this.#recoveryMessage(S, log.args.backup, readyAt, now, 'RECOVERY STARTED') };
        break;
      }
      case 'RecoveryCancelled': {
        if (observed) Object.assign(observed, { recoveryReadyAt: 0, recoveryReminded: [] });
        alert = { severity: 'warn', message: `${S}: the recovery to the backup key was cancelled.` };
        break;
      }
      case 'RecoveryExecuted': {
        const { lostPqOwner, pqOwner } = log.args;
        if (observed) Object.assign(observed, { recoveryReadyAt: 0, recoveryReminded: [], backup: zeroAddress });
        alert = {
          severity: 'critical',
          message: `${S}: recovery executed: the backup key ${short(pqOwner)} replaced the PQOwner ${short(lostPqOwner)}. Name a new backup, and revoke the old key's guardian role if it had one.`,
        };
        break;
      }
      default:
        alert = this.#safeEvent(log, safe, observed);
    }
    if (alert && observed) {
      this.#emit({ ...alert, kind: log.eventName, safe: safe.address, tx: log.transactionHash, block: log.blockNumber });
    }
  }

  /** A refill's amount in its token, as the pocket was at that block. */
  async #amountAt(safe: SafeConfig, id: Hex, amount: bigint, blockNumber: bigint): Promise<string> {
    try {
      const pocket = await this.#c.client.readContract({
        address: this.config.pocketModule,
        abi: pocketModuleAbi,
        functionName: 'getPocket',
        args: [safe.address, id],
        blockNumber,
      });
      return tokenAmount(amount, await this.token(pocket.token));
    } catch {
      return `${amount} base units`; // a node without that block's state; the alert is informational
    }
  }

  #safeEvent(log: SafeLog, safe: SafeConfig, observed: Observed | undefined): AlertBody {
    const S = safe.label;
    if (log.eventName === 'ChangedThreshold') {
      const threshold = Number(BigInt(log.word));
      if (observed) observed.threshold = threshold;
      return { severity: 'critical', message: `${S}: the Safe's threshold changed to ${threshold}.` };
    }
    const subject = getAddress(sliceHex(log.word, 12));
    const removed = subject === zeroAddress;
    switch (log.eventName) {
      case 'AddedOwner':
        if (observed) observed.owners = sorted([...observed.owners.filter((o) => o !== subject), subject]);
        return { severity: 'critical', message: `${S}: owner ${this.#name(subject, safe, '')} added.` };
      case 'RemovedOwner':
        if (observed) observed.owners = observed.owners.filter((o) => o !== subject);
        return { severity: 'critical', message: `${S}: owner ${this.#name(subject, safe, '')} removed.` };
      case 'EnabledModule':
        if (observed) observed.modules = sorted([...observed.modules.filter((m) => m !== subject), subject]);
        return this.#ours(subject)
          ? { severity: 'warn', message: `${S}: ${this.#name(subject, safe, '')} enabled.` }
          : {
              severity: 'critical',
              message: `${S}: module ${short(subject)} enabled: a module can move the vault's funds without the owners' signatures.`,
            };
      case 'DisabledModule':
        if (observed) observed.modules = observed.modules.filter((m) => m !== subject);
        return { severity: 'warn', message: `${S}: module ${this.#name(subject, safe, '')} disabled.` };
      case 'ChangedGuard': {
        const was = observed?.guard;
        if (observed) observed.guard = subject;
        if (this.#pqGuard(subject)) {
          return {
            severity: 'warn',
            message: `${S}: PQGuard installed: every Safe transaction now needs the post-quantum signature.`,
          };
        }
        return {
          severity: 'critical',
          message: removed
            ? `${S}: transaction guard removed${was !== undefined && this.#pqGuard(was) ? ' (it was PQGuard)' : ''}.`
            : `${S}: transaction guard set to ${short(subject)}: it can block Safe transactions, such as cancelling a migration.`,
        };
      }
      case 'ChangedModuleGuard':
        if (observed) observed.moduleGuard = subject;
        return {
          severity: 'critical',
          message: removed
            ? `${S}: module guard removed.`
            : `${S}: module guard set to ${short(subject)}: it can block refills and the escape hatch.`,
        };
      default:
        if (observed) observed.fallbackHandler = subject;
        return {
          severity: 'critical',
          message: removed
            ? `${S}: fallback handler removed.`
            : `${S}: fallback handler set to ${short(subject)}: it answers signature checks made in the vault's name (permits, orders).`,
        };
    }
  }

  #ours(module: Address): boolean {
    return sameAddress(module, this.config.pocketModule) || sameAddress(module, this.config.escapeHatch);
  }

  /** Whether `guard` is the PQGuard deployment named in the config. */
  #pqGuard(guard: Address): boolean {
    return this.config.pqGuard !== undefined && sameAddress(guard, this.config.pqGuard);
  }

  /** A readable name for an address that acted on a vault. */
  #name(address: Address, safe: SafeConfig, fallback: string): string {
    if (sameAddress(address, safe.address)) return 'the Safe itself';
    const view = this.#last?.safes.find((v) => v.config.address === safe.address);
    if (view && sameAddress(address, view.hatch.pqOwner)) return `the post-quantum key (PQOwner ${short(address)})`;
    if (sameAddress(address, this.address)) return `this keeper (${short(address)})`;
    if (sameAddress(address, this.config.pocketModule)) return `PocketModule (${short(address)})`;
    if (sameAddress(address, this.config.escapeHatch)) return `EscapeHatchModule (${short(address)})`;
    if (this.#pqGuard(address)) return `PQGuard (${short(address)})`;
    return `${fallback}${short(address)}`;
  }

  // -----------------------------------------------------------------------------------------------------------
  // State checks
  // -----------------------------------------------------------------------------------------------------------

  async #check(snapshot: Snapshot): Promise<void> {
    for (const { config, error } of snapshot.failed) {
      this.#raise(`read-failing:${config.address}`, config.address, () => ({
        severity: 'critical',
        kind: 'read-failing',
        message: `${config.label}: the keeper cannot read this vault (${error}), so it is not watched until that is fixed.`,
      }));
    }
    for (const view of snapshot.safes) {
      const safe = view.config;
      const where: Where = { safe: safe.address, block: snapshot.block, at: snapshot.time };
      this.#resolve(`read-failing:${safe.address}`, safe.address, () => `${safe.label}: the keeper can read this vault again.`);
      const state = this.#safeState(safe.address);
      const facts = observe(view);
      if (state.observed === undefined) {
        state.observed = {
          ...facts,
          reminded: this.#passedReminders(facts.migrationReadyAt, snapshot.time, view.hatch.delay),
          recoveryReminded: this.#passedReminders(facts.recoveryReadyAt, snapshot.time, view.hatch.delay),
        };
        await this.#firstLook(view, where);
      } else {
        this.#compare(view, state.observed, facts, where);
        Object.assign(state.observed, facts);
        this.#remind(view, state.observed, where);
      }
      await this.#conditions(view);
    }

    if (snapshot.keeperBalance !== undefined && this.address !== undefined) {
      const balance = snapshot.keeperBalance;
      const keeper = this.address;
      const symbol = this.config.nativeSymbol;
      this.#condition(
        'keeper-balance',
        balance < parseEther(this.config.minKeeperBalance),
        undefined,
        () => ({
          severity: 'warn',
          kind: 'keeper-balance',
          message: `The keeper ${short(keeper)} has ${formatEther(balance)} ${symbol}, below ${this.config.minKeeperBalance}: refills and relays stop when it runs out.`,
        }),
        () => `The keeper's balance is above ${this.config.minKeeperBalance} ${symbol} again.`,
      );
    }
  }

  /** The first read of a vault: what is wrong right now, then a summary. Its history is not replayed. */
  async #firstLook(view: SafeView, where: Where): Promise<void> {
    const safe = view.config;
    const S = safe.label;
    const emit = (severity: Severity, kind: string, message: string) => this.#emit({ ...where, severity, kind, message });
    if (view.frozen) emit('warn', 'safe-frozen', `${S}: every pocket is frozen; unfreezing needs a Safe transaction.`);
    const { readyAt, recoveryReadyAt, delay } = view.hatch;
    if (readyAt !== 0) {
      if (where.at > readyAt + delay) emit('info', 'migration-lapsed', this.#lapsedMessage(S, 'escape-hatch migration', readyAt + delay));
      else emit('critical', 'migration-pending', this.#pendingMessage(S, readyAt, where.at));
    }
    if (recoveryReadyAt !== 0) {
      if (where.at > recoveryReadyAt + delay) {
        emit('info', 'recovery-lapsed', this.#lapsedMessage(S, 'recovery to the backup key', recoveryReadyAt + delay));
      } else {
        emit('critical', 'recovery-pending', this.#recoveryMessage(S, view.hatch.backup, recoveryReadyAt, where.at));
      }
    }
    for (const pocket of view.pockets) {
      if (pocket.agent !== zeroAddress && pocket.frozen) emit('warn', 'pocket-frozen', `${S}: pocket ${pocket.label} is frozen.`);
    }
    const others = view.modules.filter((m) => !this.#ours(m));
    for (const module of others) {
      emit(
        'warn',
        'module-enabled',
        `${S}: module ${short(module)} is enabled besides PocketModule and EscapeHatchModule: it can move the vault's funds without the owners' signatures.`,
      );
    }
    if (view.guard !== zeroAddress && !this.#pqGuard(view.guard)) {
      emit('warn', 'guard', `${S}: transaction guard ${short(view.guard)} is set: it can block Safe transactions, such as cancelling a migration.`);
    }
    if (view.moduleGuard !== zeroAddress) {
      emit('warn', 'module-guard', `${S}: module guard ${short(view.moduleGuard)} is set: it can block refills and the escape hatch.`);
    }
    if (view.fallbackHandler !== zeroAddress) {
      emit(
        'warn',
        'fallback-handler',
        `${S}: fallback handler ${short(view.fallbackHandler)} is set: it answers signature checks made in the vault's name (permits, token authorizations, orders), and Safe's handlers accept any threshold of owners for them, without the post-quantum key.`,
      );
    }

    const pockets: string[] = [];
    for (const p of view.pockets) {
      if (p.agent === zeroAddress) continue;
      const cap = tokenAmount(p.cap, await this.token(p.token));
      pockets.push(`${p.label} ${cap} per ${duration(p.period)}${p.frozen ? ' (frozen)' : ''}`);
    }
    const hatch =
      this.#hatchProblem(view) === undefined ? `escape hatch armed (delay ${duration(view.hatch.delay)})` : 'escape hatch NOT armed';
    const extras = others.length > 0 ? `; other modules: ${others.map(short).join(', ')}` : '';
    const guard = this.#pqGuard(view.guard) ? ', PQGuard on' : '';
    const backup = view.hatch.backup === zeroAddress ? 'no backup key' : `backup key ${short(view.hatch.backup)}`;
    emit(
      'info',
      'watching',
      `Watching ${S} (${short(safe.address)}): ${view.threshold} of ${view.owners.length} owners${guard}, ${hatch}, ${backup}, ${view.frozen ? 'pockets FROZEN' : 'not frozen'}; pockets: ${pockets.join(', ') || 'none'}${extras}.`,
    );
  }

  /** Reports what changed without an event the keeper saw: a reorganization, or a gap in a provider's logs. */
  #compare(view: SafeView, before: Observed, now: Facts, where: Where): void {
    const S = view.config.label;
    const emit = (severity: Severity, kind: string, message: string) => this.#emit({ ...where, severity, kind, message });
    if (now.frozen !== before.frozen) {
      if (now.frozen) emit('warn', 'safe-frozen', `${S}: every pocket is frozen; unfreezing needs a Safe transaction.`);
      else emit('info', 'safe-unfrozen', `${S}: the pockets are no longer frozen.`);
    }
    const delay = view.hatch.delay;
    if (now.migrationReadyAt !== before.migrationReadyAt) {
      if (now.migrationReadyAt !== 0) {
        if (where.at > now.migrationReadyAt + delay) {
          emit('info', 'migration-lapsed', this.#lapsedMessage(S, 'escape-hatch migration', now.migrationReadyAt + delay));
        } else {
          emit('critical', 'migration-pending', this.#pendingMessage(S, now.migrationReadyAt, where.at));
        }
        before.reminded = this.#passedReminders(now.migrationReadyAt, where.at, delay);
      } else {
        emit('info', 'migration-cleared', `${S}: no escape-hatch migration is pending any more.`);
        before.reminded = [];
      }
    }
    if (now.recoveryReadyAt !== (before.recoveryReadyAt ?? 0)) {
      if (now.recoveryReadyAt !== 0) {
        if (where.at > now.recoveryReadyAt + delay) {
          emit('info', 'recovery-lapsed', this.#lapsedMessage(S, 'recovery to the backup key', now.recoveryReadyAt + delay));
        } else {
          emit('critical', 'recovery-pending', this.#recoveryMessage(S, now.backup, now.recoveryReadyAt, where.at));
        }
        before.recoveryReminded = this.#passedReminders(now.recoveryReadyAt, where.at, delay);
      } else {
        emit('info', 'recovery-cleared', `${S}: no recovery to the backup key is pending any more.`);
        before.recoveryReminded = [];
      }
    }
    if (before.backup !== undefined && now.backup !== before.backup) {
      emit(
        'warn',
        'backup-changed',
        now.backup === zeroAddress
          ? `${S}: the vault no longer names a backup post-quantum key.`
          : `${S}: the backup post-quantum key is now ${short(now.backup)}.`,
      );
    }
    const added = now.owners.filter((o) => !before.owners.includes(o));
    const gone = before.owners.filter((o) => !now.owners.includes(o));
    if (added.length > 0 || gone.length > 0) {
      const change = [...added.map((o) => `+${short(o)}`), ...gone.map((o) => `-${short(o)}`)].join(', ');
      emit('critical', 'owners-changed', `${S}: the Safe's owners changed (${change}); it has ${now.owners.length} now.`);
    }
    if (now.threshold !== before.threshold) emit('critical', 'threshold-changed', `${S}: the Safe's threshold is now ${now.threshold}.`);
    for (const module of now.modules.filter((m) => !before.modules.includes(m))) {
      if (this.#ours(module)) emit('warn', 'module-enabled', `${S}: ${this.#name(module, view.config, '')} is enabled.`);
      else {
        emit('critical', 'module-enabled', `${S}: module ${short(module)} is enabled: it can move the vault's funds without the owners' signatures.`);
      }
    }
    for (const module of before.modules.filter((m) => !now.modules.includes(m))) {
      emit('warn', 'module-disabled', `${S}: module ${this.#name(module, view.config, '')} is disabled.`);
    }
    const unset = (a: Address) => (a === zeroAddress ? 'unset' : short(a));
    if (now.guard !== before.guard) {
      if (this.#pqGuard(now.guard)) emit('warn', 'guard', `${S}: the transaction guard is now PQGuard (${short(now.guard)}).`);
      else emit('critical', 'guard', `${S}: the transaction guard is now ${unset(now.guard)}.`);
    }
    if (now.moduleGuard !== before.moduleGuard) emit('critical', 'module-guard', `${S}: the module guard is now ${unset(now.moduleGuard)}.`);
    if (now.fallbackHandler !== before.fallbackHandler) {
      emit('critical', 'fallback-handler', `${S}: the fallback handler is now ${unset(now.fallbackHandler)}.`);
    }
    for (const pocket of view.pockets) {
      const was = before.pockets[pocket.id];
      const is = now.pockets[pocket.id];
      if (was === undefined) {
        // newly watched: reported as a first read would
        if (is.exists && is.frozen) emit('warn', 'pocket-frozen', `${S}: pocket ${pocket.label} is frozen.`);
        continue;
      }
      if (was.exists !== is.exists) {
        if (is.exists) emit('warn', 'pocket-created', `${S}: pocket ${pocket.label} exists now.`);
        else emit('info', 'pocket-removed', `${S}: pocket ${pocket.label} no longer exists.`);
        continue;
      }
      if (!is.exists) continue;
      if (was.frozen !== is.frozen) {
        if (is.frozen) emit('warn', 'pocket-frozen', `${S}: pocket ${pocket.label} is frozen.`);
        else emit('info', 'pocket-unfrozen', `${S}: pocket ${pocket.label} is no longer frozen.`);
      }
      const changed = was.agent !== is.agent || was.token !== is.token || was.cap !== is.cap || was.period !== is.period;
      if (was.agent !== undefined && changed) {
        emit('warn', 'pocket-changed', `${S}: pocket ${pocket.label} changed: agent ${short(pocket.agent)}, cap ${pocket.cap} base units per ${duration(pocket.period)}.`);
      }
    }
  }

  #recoveryMessage(S: string, backup: Address, readyAt: number, now: number, lead = 'a recovery to the backup key is pending'): string {
    return `${S}: ${lead}. From ${utc(readyAt)} (${until(readyAt, now)}) anyone can make the backup key ${short(backup)} the PQOwner in place of the current one. If you did not start it, cancel it with both keys (cancelRecovery) and name a new backup.`;
  }

  #lapsedMessage(S: string, what: string, lapsedAt: number): string {
    return `${S}: the ${what} was not executed by ${utc(lapsedAt)} and has lapsed: nobody can execute it any more; it can be started again.`;
  }

  #pendingMessage(S: string, readyAt: number, now: number): string {
    return `${S}: an escape-hatch migration is pending. From ${utc(readyAt)} (${until(readyAt, now)}) anyone can remove every owner except the PQOwner. If you did not start it, cancel it with both keys and rotate the post-quantum key.`;
  }

  #remind(view: SafeView, observed: Observed, where: Where): void {
    const S = view.config.label;
    const delay = view.hatch.delay;
    const remind = (
      readyAt: number,
      reminded: number[],
      kind: string,
      what: string,
      left: (seconds: number) => string,
      now: string,
    ) => {
      if (readyAt === 0) return;
      if (where.at > readyAt + delay) {
        // Not executed in time: it can no longer run. Reported once, instead of the reminders it missed.
        if (!reminded.includes(LAPSE_REPORTED)) {
          this.#emit({ ...where, severity: 'info', kind: kind.replace('reminder', 'lapsed'), message: this.#lapsedMessage(S, what, readyAt + delay) });
          reminded.push(...this.#offsets.filter((o) => !reminded.includes(o)), LAPSE_REPORTED);
        }
        return;
      }
      const due = this.#offsets.filter((offset) => where.at >= readyAt - offset && !reminded.includes(offset));
      if (due.length === 0) return;
      const seconds = readyAt - where.at;
      this.#emit({ ...where, severity: 'critical', kind, message: seconds > 0 ? left(seconds) : now });
      reminded.push(...due);
    };

    const migration = observed.migrationReadyAt;
    remind(
      migration,
      observed.reminded,
      'migration-reminder',
      'escape-hatch migration',
      (seconds) =>
        `${S}: ${duration(seconds)} left before anyone can execute the pending escape-hatch migration (${utc(migration)}). Cancel it with both keys if you did not start it.`,
      `${S}: the escape-hatch migration can now be executed by anyone, until ${utc(migration + delay)}: every owner except the PQOwner will be removed.`,
    );
    const recovery = observed.recoveryReadyAt ?? 0;
    remind(
      recovery,
      (observed.recoveryReminded ??= []),
      'recovery-reminder',
      'recovery to the backup key',
      (seconds) =>
        `${S}: ${duration(seconds)} left before anyone can execute the pending recovery to the backup key (${utc(recovery)}). Cancel it with both keys if you did not start it.`,
      `${S}: the recovery can now be executed by anyone, until ${utc(recovery + delay)}, unless a migration is pending: the backup key will replace the PQOwner.`,
    );
  }

  async #conditions(view: SafeView): Promise<void> {
    const safe = view.config;
    const S = safe.label;
    const live = new Set<string>();
    const condition = (key: string, active: boolean, raise: () => AlertBody & { kind: string }, resolved: () => string) => {
      live.add(key);
      this.#condition(key, active, safe.address, raise, resolved);
    };

    // Owners other than the PQOwner who can meet the threshold on their own: a quantum attacker who derives their
    // ECDSA keys controls the vault, unless PQGuard makes the post-quantum signature mandatory, and nothing acts
    // around the guard: a fallback handler signs for the vault (ERC-1271) and modules move funds without it.
    const pqOwner = view.hatch.pqOwner;
    const classical = view.owners.filter((o) => !sameAddress(o, pqOwner)).length;
    const around = [
      ...(this.#pqGuard(view.guard) ? [] : ['PQGuard is not installed']),
      ...(view.fallbackHandler !== zeroAddress ? [`the fallback handler ${short(view.fallbackHandler)} signs for the vault`] : []),
      ...view.modules.filter((m) => !this.#ours(m)).map((m) => `module ${short(m)} acts without the guard`),
    ];
    condition(
      `ecdsa-quorum:${safe.address}`,
      pqOwner !== zeroAddress && classical >= view.threshold && around.length > 0,
      () => ({
        severity: 'warn',
        kind: 'ecdsa-quorum',
        message: `${S}: ${classical} owner${classical === 1 ? '' : 's'} other than the PQOwner can meet the threshold of ${view.threshold} without the post-quantum key (${around.join('; ')}), so a quantum attacker who derives their keys controls the vault. Install PQGuard (and name it as pqGuard in this config) and remove what acts around it, or change the owners or the threshold.`,
      }),
      () => `${S}: the post-quantum signature is mandatory again.`,
    );
    const problem = this.#hatchProblem(view);
    condition(
      `hatch-unarmed:${safe.address}`,
      problem !== undefined,
      () => ({
        severity: 'critical',
        kind: 'hatch-unarmed',
        message: `${S}: the escape hatch cannot run: ${problem}. The vault has no post-quantum way out until this is fixed.`,
      }),
      () => `${S}: the escape hatch is armed again.`,
    );
    condition(
      `pockets-disabled:${safe.address}`,
      !view.pocketsEnabled,
      () => ({ severity: 'warn', kind: 'pockets-disabled', message: `${S}: PocketModule is not enabled on the Safe, so no pocket can be refilled.` }),
      () => `${S}: PocketModule is enabled again.`,
    );
    for (const pocket of view.pockets) {
      const exists = pocket.agent !== zeroAddress;
      condition(
        `pocket-missing:${safe.address}:${pocket.id}`,
        pocket.configured && !exists,
        () => ({ severity: 'warn', kind: 'pocket-missing', message: `${S}: pocket ${pocket.label} from the config does not exist on chain.` }),
        () => `${S}: pocket ${pocket.label} exists now.`,
      );
      condition(
        `pocket-unreadable:${safe.address}:${pocket.id}`,
        exists && pocket.error !== undefined,
        () => ({
          severity: 'warn',
          kind: 'pocket-unreadable',
          message: `${S}: pocket ${pocket.label} cannot be read (${pocket.error}), so it is not refilled; its token may be paused.`,
        }),
        () => `${S}: pocket ${pocket.label} can be read again.`,
      );
      if (exists) live.add(`refill-failing:${safe.address}:${pocket.id}`);
    }

    if (view.frozen) {
      // Nothing is refilled while frozen: what was reported about the vault's balances stands.
      for (const key of Object.keys(this.#state.conditions)) if (key.startsWith(`vault-low:${safe.address}:`)) live.add(key);
    } else {
      const needed = new Map<Address, bigint>();
      for (const p of view.pockets) {
        if (p.agent !== zeroAddress && !p.frozen) needed.set(p.token, (needed.get(p.token) ?? 0n) + p.cap);
      }
      for (const [token, need] of needed) {
        const key = `vault-low:${safe.address}:${token}`;
        const has = view.vault.get(token);
        if (has === undefined) {
          live.add(key); // the token cannot be read right now
          continue;
        }
        const info = await this.token(token);
        condition(
          key,
          has < need,
          () => ({
            severity: 'warn',
            kind: 'vault-low',
            message: `${S}: the vault holds ${tokenAmount(has, info)}, less than one window of its pockets' caps (${tokenAmount(need, info)}).`,
          }),
          () => `${S}: the vault holds enough ${info.symbol} for its pockets again.`,
        );
      }
    }

    // Pockets and tokens the vault no longer has, or the config no longer lists, leave no condition open.
    for (const [key, open] of Object.entries(this.#state.conditions)) {
      const [kind, subject] = key.split(':');
      if (subject === safe.address && SCOPED.has(kind) && !live.has(key)) {
        this.#resolve(key, safe.address, () => `${S}: no longer applies: ${open.message}`);
      }
    }
  }

  #hatchProblem(view: SafeView): string | undefined {
    if (!view.hatch.enabled) return 'EscapeHatchModule is not enabled on the Safe';
    if (view.hatch.pqOwner === zeroAddress) return 'it is not configured';
    if (!view.hatch.pqOwnerIsOwner) return `its PQOwner ${short(view.hatch.pqOwner)} is not an owner of the Safe`;
    return undefined;
  }

  // -----------------------------------------------------------------------------------------------------------
  // Refills
  // -----------------------------------------------------------------------------------------------------------

  async #refillAll(snapshot: Snapshot): Promise<Refill[]> {
    const done: Refill[] = [];
    if (this.#c.wallet === undefined || !this.config.refill.enabled) return done;
    for (const view of snapshot.safes) {
      if (view.frozen || !view.pocketsEnabled) continue;
      for (const pocket of view.pockets) {
        if (pocket.agent === zeroAddress || pocket.frozen || !pocket.refillable) continue;
        if (pocket.refillable < (await this.#threshold(pocket))) continue;
        const wait = this.#backoff.get(`${view.config.address}:${pocket.id}`);
        if (wait !== undefined && Date.now() < wait.until) continue;
        const refill = await this.#queue.run(() => this.#refill(view.config, pocket));
        if (refill) done.push(refill);
      }
    }
    return done;
  }

  /** The smallest refill worth a transaction: `minRefill` of the pocket or the default, at most the cap. */
  async #threshold(pocket: PocketView): Promise<bigint> {
    const spec = pocket.minRefill ?? this.config.refill.minRefill;
    const amount =
      'percent' in spec
        ? (pocket.cap * BigInt(Math.round(spec.percent * 100))) / 10_000n
        : parseUnits(spec.units, (await this.token(pocket.token)).decimals);
    return amount < 1n ? 1n : amount > pocket.cap ? pocket.cap : amount;
  }

  async #refill(safe: SafeConfig, pocket: PocketView): Promise<Refill | undefined> {
    const { client, account } = this.#signer();
    const key = `refill-failing:${safe.address}:${pocket.id}`;
    const S = safe.label;
    const fail = (problem: string) =>
      this.#raise(key, safe.address, () => ({
        severity: 'warn',
        kind: 'refill-failing',
        message: `${S}: refilling pocket ${pocket.label} fails: ${problem}`,
      }));
    let simulated;
    try {
      // Simulated against the latest block: what the snapshot allowed may have changed.
      simulated = await client.simulateContract({
        account,
        address: this.config.pocketModule,
        abi: pocketModuleAbi,
        functionName: 'refill',
        args: [safe.address, pocket.id],
      });
    } catch (err) {
      if (isTransportError(err)) throw err;
      const reason = revertReason(err);
      if (reason === 'Frozen()' || reason === 'UnknownPocket()') return undefined; // the events will say why
      const hint =
        reason === 'TransferFailed()' ? ` Does the vault still hold enough ${(await this.token(pocket.token)).symbol}?` : '';
      fail(`${errorMessage(err)}.${hint}`);
      return undefined;
    }
    if (simulated.result === 0n) return undefined;
    const backoff = `${safe.address}:${pocket.id}`;
    try {
      const { tx, receipt } = await this.#transact(simulated.request, false);
      this.#log(`refill ${S}/${pocket.label}: ${tx}`);
      if (receipt.status !== 'success') {
        this.#backOff(backoff);
        fail(`transaction ${tx} reverted on chain; the keeper waits before trying again.`);
        return undefined;
      }
      this.#backoff.delete(backoff);
      this.#resolve(key, safe.address, () => `${S}: pocket ${pocket.label} refills again.`);
      return { safe: safe.address, pocket: pocket.id, amount: simulated.result, tx };
    } catch (err) {
      if (isTransportError(err)) throw err;
      const reason = revertReason(err);
      if (reason === 'Frozen()' || reason === 'UnknownPocket()') return undefined;
      fail(`${errorMessage(err)}.`);
      return undefined;
    }
  }

  #backOff(key: string): void {
    const delay = Math.min((this.#backoff.get(key)?.delay ?? 30_000) * 2, 3_600_000);
    this.#backoff.set(key, { until: Date.now() + delay, delay });
  }

  /** When the next pass should run: at the poll interval, or right after a pocket that needs funds gets a new window. */
  #nextTickIn(snapshot: Snapshot): number {
    let next = this.config.pollSeconds;
    for (const view of snapshot.safes) {
      if (view.frozen) continue;
      for (const p of view.pockets) {
        if (p.agent === zeroAddress || p.frozen || p.windowStart === 0 || p.balance === undefined || p.balance >= p.cap) continue;
        const resetIn = p.windowStart + p.period - snapshot.time;
        if (resetIn > 0) next = Math.min(next, resetIn + 1);
      }
    }
    return Math.max(1, next);
  }

  // -----------------------------------------------------------------------------------------------------------
  // Bookkeeping
  // -----------------------------------------------------------------------------------------------------------

  #emit(alert: Alert): void {
    this.#alerts.push(alert);
    try {
      const delivered = this.#notifier.notify(alert);
      if (delivered instanceof Promise) delivered.catch((err: unknown) => this.#log(`alert delivery failed: ${errorMessage(err)}`));
    } catch (err) {
      this.#log(`alert delivery failed: ${errorMessage(err)}`);
    }
  }

  /** Reports a condition when it starts and when it clears, never in between. */
  #condition(
    key: string,
    active: boolean,
    safe: Address | undefined,
    raise: () => AlertBody & { kind: string },
    resolved: () => string,
  ): void {
    if (active) this.#raise(key, safe, raise);
    else this.#resolve(key, safe, resolved);
  }

  #raise(key: string, safe: Address | undefined, raise: () => AlertBody & { kind: string }): boolean {
    if (this.#state.conditions[key] !== undefined) return false;
    const alert = raise();
    this.#state.conditions[key] = { since: Math.floor(Date.now() / 1000), message: alert.message };
    this.#emit({ ...alert, safe });
    return true;
  }

  #resolve(key: string, safe: Address | undefined, resolved: () => string): boolean {
    if (this.#state.conditions[key] === undefined) return false;
    const message = resolved();
    delete this.#state.conditions[key];
    this.#emit({ severity: 'info', kind: 'resolved', message, safe });
    return true;
  }

  /**
   * Reminder offsets that a migration or recovery ready at `readyAt` has already passed at `now`; with its `delay`,
   * LAPSE_REPORTED too once it has lapsed.
   */
  #passedReminders(readyAt: number, now: number, delay?: number): number[] {
    if (readyAt === 0) return [];
    const passed = this.#offsets.filter((offset) => now >= readyAt - offset);
    return delay !== undefined && now > readyAt + delay ? [...passed, LAPSE_REPORTED] : passed;
  }

  #watched(address: Address): SafeConfig | undefined {
    return this.config.safes.find((s) => sameAddress(s.address, address));
  }

  #safeState(address: Address): SafeState {
    this.#state.safes[address] ??= { discovered: [] };
    return this.#state.safes[address];
  }

  #pockets(safe: SafeConfig): (PocketConfig & { configured: boolean })[] {
    const list = safe.pockets.map((p) => ({ ...p, configured: true }));
    for (const id of this.#safeState(safe.address).discovered) {
      if (!list.some((p) => p.id === id)) list.push({ id, label: `${id.slice(0, 10)}…`, configured: false });
    }
    return list;
  }

  #pocketLabel(safe: SafeConfig, id: Hex): string {
    return safe.pockets.find((p) => p.id === id)?.label ?? `${id.slice(0, 10)}…`;
  }

  #discover(safe: SafeConfig, id: Hex): void {
    const state = this.#safeState(safe.address);
    if (!safe.pockets.some((p) => p.id === id) && !state.discovered.includes(id)) state.discovered.push(id);
  }

  #discoveredIds(): string {
    return Object.values(this.#state.safes)
      .flatMap((s) => s.discovered)
      .join();
  }

  #save(): void {
    saveState(this.config.stateFile, this.#state);
  }
}
