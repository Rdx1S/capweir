// Helpers for an agent that pays from its pocket: read the pocket on chain, and guard an x402 client so that it
// signs no payment the pocket cannot make (wrong chain or token, frozen, short) or should not make (above a
// per-payment limit, to a payee outside an allowlist, valid for too long). Payments still go through the stock x402
// client; the guard plugs into its policy and hooks. The x402 types are described here by the fields used, so the SDK
// does not depend on the x402 packages.
//
// The guard expects merchants to be hostile. It pays only x402 v2 `exact` payments made by EIP-3009 transfer
// authorization (USDC's transferWithAuthorization) in the pocket's token, and:
// - reserves each payment against a fresh read of the pocket before the client signs it, so payments made at once
//   cannot count one balance;
// - checks the signed payment against the terms it reserved and its limits before the client may send it;
// - holds every signed payment it sees, the ones it lets out and the ones it stops, until the chain shows the
//   authorization used or the authorization expires: a merchant that keeps a signed payment, or says it failed, and a
//   signer that keeps what it signed, cannot make the guard sign beyond the balance;
// - caps how long a signed payment stays valid (`maxValiditySeconds`), since the merchant picks it, and how many
//   payments may be outstanding, in all and per payee address;
// - with `install`, freezes the terms each call sees, so no hook can change them after the guard's check; refuses any
//   payload the client returns that it did not check, such as one a failure hook recovered or a later hook replaced;
//   and releases the reservation of a call that signs nothing;
// - never throws from the response hook, which runs after the payment went through.
// It protects against merchants and faulty hooks, not against hostile code in the agent's process: whatever can reach
// the client's schemes or the key can sign without asking the guard. The pocket's on-chain cap bounds what any agent
// key can lose, guard or not. What the guard holds lives in the guard: use one long-lived guard per agent key, and
// carry `checkpoint()` over a restart.
import {
  type Address,
  type BlockTag,
  type Hex,
  encodeFunctionData,
  erc20Abi,
  getAddress,
  isAddress,
  keccak256,
  parseAbi,
  toBytes,
  zeroAddress,
  zeroHash,
} from 'viem';

const pocketModuleAbi = parseAbi([
  'function getPocket(address safe, bytes32 id) view returns ((address agent, uint96 cap, address token, uint32 period, uint64 windowStart, uint96 toppedUp, bool frozen))',
  'function safeFrozen(address safe) view returns (bool)',
  'function refillable(address safe, bytes32 id) view returns (uint256)',
  'function freezePocket(address safe, bytes32 id)',
]);

/** EIP-3009: whether an authorization nonce was used or cancelled. */
const eip3009Abi = parseAbi(['function authorizationState(address authorizer, bytes32 nonce) view returns (bool)']);

/** A pocket: the PocketModule deployment, the vault and the pocket's id. */
export interface PocketRef {
  pocketModule: Address;
  safe: Address;
  /** 32 bytes: `pocketId(label)` for a pocket named by a label, as the demo and the keeper do. */
  id: Hex;
}

/** The id of a pocket named by `label`: keccak256 of its UTF-8 bytes. */
export function pocketId(label: string): Hex {
  return keccak256(toBytes(label));
}

/** The reads the helpers make: a viem PublicClient has them. */
export interface PocketReader {
  getChainId(): Promise<number>;
  getBlock(args?: { blockTag?: BlockTag }): Promise<{ number: bigint | null; timestamp: bigint }>;
  readContract(args: {
    address: Address;
    abi: readonly unknown[];
    functionName: string;
    args?: readonly unknown[];
    blockNumber?: bigint;
  }): Promise<unknown>;
  getBalance(args: { address: Address; blockNumber?: bigint }): Promise<bigint>;
}

export interface PocketState {
  agent: Address;
  /** The pocket's ERC-20 token, or the zero address for the native coin. */
  token: Address;
  cap: bigint;
  /** Window length in seconds. */
  period: number;
  /** The pocket or its whole vault is frozen: nothing is refilled until the vault's owners unfreeze it. */
  frozen: boolean;
  /** What the agent holds now: what it can spend. */
  balance: bigint;
  /** What a refill would move now (0 when frozen, full, or this window's allowance is used). */
  refillable: bigint;
  /** When the current window ends, in seconds; from then the next window's allowance can be refilled. */
  windowEndsAt: number;
  /** The chain's time at the read, in seconds. */
  now: number;
}

/** A block the reads are pinned to. */
interface PinnedBlock {
  number: bigint;
  timestamp: bigint;
}

/** Reads a pocket at the latest block. Throws if it does not exist. */
export async function readPocket(client: PocketReader, ref: PocketRef): Promise<PocketState> {
  return (await snapshot(client, ref)).state;
}

/**
 * The pocket at one block, never one before `floor`: a load-balanced endpoint can answer from a node behind the one
 * it answered from before, and reading an older state could bring back funds already spent. Reads pinned to a block
 * can fail on such endpoints, so a failed snapshot is tried once more.
 */
async function snapshot(client: PocketReader, ref: PocketRef, floor?: PinnedBlock): Promise<{ state: PocketState; block: PinnedBlock }> {
  for (let attempt = 0; ; attempt++) {
    try {
      return await snapshotOnce(client, ref, floor);
    } catch (err) {
      if (attempt > 0 || missingPocket(err)) throw err;
    }
  }
}

async function snapshotOnce(client: PocketReader, ref: PocketRef, floor?: PinnedBlock) {
  const latest = await client.getBlock({ blockTag: 'latest' });
  if (typeof latest.number !== 'bigint') throw new Error('the RPC endpoint returned a block without a number');
  const block: PinnedBlock =
    floor && latest.number < floor.number ? floor : { number: latest.number, timestamp: latest.timestamp };
  const read = (functionName: string, args: readonly unknown[]) =>
    client.readContract({ address: ref.pocketModule, abi: pocketModuleAbi, functionName, args, blockNumber: block.number });
  const [pocket, safeFrozen, refillable] = (await Promise.all([
    read('getPocket', [ref.safe, ref.id]),
    read('safeFrozen', [ref.safe]),
    read('refillable', [ref.safe, ref.id]),
  ])) as [
    { agent: Address; cap: bigint; token: Address; period: number; windowStart: bigint; frozen: boolean },
    boolean,
    bigint,
  ];
  if (pocket.agent === zeroAddress) throw new Error(`the vault ${ref.safe} has no pocket ${ref.id}`);
  const balance =
    pocket.token === zeroAddress
      ? await client.getBalance({ address: pocket.agent, blockNumber: block.number })
      : ((await client.readContract({
          address: pocket.token,
          abi: erc20Abi,
          functionName: 'balanceOf',
          args: [pocket.agent],
          blockNumber: block.number,
        })) as bigint);
  const state: PocketState = {
    agent: getAddress(pocket.agent),
    token: getAddress(pocket.token),
    cap: pocket.cap,
    period: pocket.period,
    frozen: pocket.frozen || safeFrozen,
    balance,
    refillable,
    windowEndsAt: Number(pocket.windowStart) + pocket.period,
    now: Number(block.timestamp),
  };
  return { state, block };
}

const missingPocket = (err: unknown) => err instanceof Error && /has no pocket/.test(err.message);

/** A transaction that freezes the pocket: the agent may send it itself (self-quarantine), as may a guardian. */
export function freezePocketCall(ref: PocketRef): { to: Address; data: Hex } {
  return {
    to: ref.pocketModule,
    data: encodeFunctionData({ abi: pocketModuleAbi, functionName: 'freezePocket', args: [ref.safe, ref.id] }),
  };
}

/** The fields of an x402 v2 payment requirement the guard reads. */
export interface PaymentRequirementsLike {
  scheme: string;
  network: string;
  asset: string;
  amount: string;
  payTo: string;
  maxTimeoutSeconds: number;
  extra?: Record<string, unknown>;
}

/** The fields of an x402 PaymentRequired response the guard reads. */
export interface PaymentRequiredLike {
  x402Version: number;
}

/** The fields of a signed x402 payment payload the guard reads. */
export interface PaymentPayloadLike {
  x402Version: number;
  accepted: PaymentRequirementsLike;
  payload: Record<string, unknown>;
}

/** What the guard reports for each payment that went out. */
export interface PaymentRecord {
  /** The merchant reports it settled. The guard does not rely on this: it watches the chain. */
  settled: boolean;
  /** What the agent signed. */
  amount: bigint;
  payTo: Address;
  asset: Address;
  network: string;
  /** The EIP-3009 authorization's nonce. */
  nonce?: Hex;
  /** The settlement transaction, as the merchant reports it. */
  transaction?: Hex;
  /** Why it was not settled. */
  reason?: string;
}

/** A signed payment the guard holds back until the chain shows it used or it expires. */
export interface PendingPayment {
  nonce: Hex;
  amount: bigint;
  payTo: Address;
  /** EIP-3009 validBefore, in chain seconds. */
  validBefore: bigint;
}

/** A payment reserved but not seen signed: held blindly, by the wall clock, since its nonce is not known. */
export interface ReservedPayment {
  amount: bigint;
  payTo: Address;
  /** Until when it is held, in milliseconds since the epoch. */
  until: number;
}

/**
 * What a guard must remember across a restart: the pocket it guards, the payments it holds back (signed ones by their
 * nonce, reservations in flight blindly) and the newest block it has read.
 */
export interface GuardCheckpoint {
  network: string;
  pocket: PocketRef;
  agent: Address;
  pending: PendingPayment[];
  reserved: ReservedPayment[];
  block: { number: bigint; timestamp: bigint };
}

export interface PocketGuardOptions {
  client: PocketReader;
  pocket: PocketRef;
  /** The CAIP-2 network of the pocket's chain, such as `eip155:8453`. It must be the chain `client` reads. */
  network: string;
  /** The largest payment, in the token's smallest units. */
  maxPerPayment?: bigint;
  /** Pay these addresses only. */
  payees?: readonly Address[];
  /**
   * The longest a signed payment may stay valid, in seconds; the merchant's `maxTimeoutSeconds` may not exceed it.
   * A merchant that never settles a payment keeps it held for about this long (plus a minute of clock skew).
   * Default 300.
   */
  maxValiditySeconds?: number;
  /** The most payments outstanding at once (reserved or signed, not yet settled or expired). Default 64. */
  maxPending?: number;
  /**
   * The most payments outstanding at once to one payee address. Default 4. It keeps a payee that never settles from
   * taking every slot, but a merchant names the payee in each 402 and can name a new one each time: only `payees`
   * stops that, and `maxPending` bounds it.
   */
  maxPendingPerPayee?: number;
  /** What a guard for this pocket held before, from its `checkpoint()`, such as before a restart. JSON copies work. */
  checkpoint?: GuardCheckpoint;
  /**
   * When the pocket holds less than a payment, wait this long for a refill (the keeper tops pockets up as windows
   * reset) or for held payments to clear, before refusing. Default 0: refuse at once.
   */
  waitForRefillMs?: number;
  /** How often to look while waiting. Default 1 s, at least 50 ms. */
  pollMs?: number;
  /** Called for every payment that went out, settled or not. What it throws is ignored. */
  onPayment?: (payment: PaymentRecord) => void | Promise<void>;
}

type Abort = { abort: true; reason: string };

export interface PocketPaymentGuard {
  /** The pocket as read when the guard was made. */
  readonly pocket: PocketState;
  /** What the guard holds back now: payments reserved and signed payments not yet settled or expired. */
  readonly held: () => bigint;
  /**
   * What to give a later guard as `checkpoint`: the payments held back now, including reservations whose signing is
   * still under way, and the newest block read.
   */
  readonly checkpoint: () => GuardCheckpoint;
  /**
   * An x402 PaymentPolicy: keeps the requirements this pocket may pay (its network and token, within the limits). If
   * none qualifies it keeps them all, so that `beforePayment` refuses with the reason.
   */
  readonly policy: <R extends PaymentRequirementsLike>(x402Version: number, requirements: R[]) => R[];
  /**
   * An x402 onBeforePaymentCreation hook: refuses, before anything is signed, what the pocket cannot pay now, and
   * reserves what it can.
   */
  readonly beforePayment: (context: {
    paymentRequired: PaymentRequiredLike;
    selectedRequirements: PaymentRequirementsLike;
  }) => Promise<void | Abort>;
  /**
   * An x402 onAfterPaymentCreation hook: checks the signed payment against the terms reserved and the limits, and
   * holds it back; when it does not pass, still holds what was signed, and throws, so that the client sends nothing.
   */
  readonly afterPaymentCreation: (context: {
    paymentRequired: PaymentRequiredLike;
    selectedRequirements: PaymentRequirementsLike;
    paymentPayload: PaymentPayloadLike;
  }) => Promise<void>;
  /** An x402 onPaymentCreationFailure hook: releases the reservation of a payment that was not signed. */
  readonly afterPaymentFailure: (context: {
    paymentRequired: PaymentRequiredLike;
    selectedRequirements: PaymentRequirementsLike;
  }) => Promise<void>;
  /** An x402 onPaymentResponse hook: reports each payment to `onPayment`. Never throws. */
  readonly afterPayment: (context: {
    paymentPayload: PaymentPayloadLike;
    requirements: PaymentRequirementsLike;
    settleResponse?: { success: boolean; transaction?: string; errorReason?: string };
    paymentRequired?: unknown;
    error?: Error;
  }) => Promise<void>;
  /**
   * Registers the policy and the hooks on an x402Client, and makes its createPaymentPayload refuse any payload the
   * guard did not check. Returns the client. Hooks then see a frozen copy of the PaymentRequired object, one per call.
   * Install the guard before registering other payment-creation hooks: one that runs before the guard's and fails
   * after signing would hide that signature from it. On an x402Client that already has such hooks, `install` throws.
   */
  install<C extends GuardableClient<C>>(client: C): C;
}

/** The x402Client members `install` uses (properties, so that their hook types are checked strictly). */
export interface GuardableClient<C> {
  registerPolicy: (policy: PocketPaymentGuard['policy']) => C;
  onBeforePaymentCreation: (hook: PocketPaymentGuard['beforePayment']) => C;
  onAfterPaymentCreation: (hook: PocketPaymentGuard['afterPaymentCreation']) => C;
  onPaymentCreationFailure: (hook: PocketPaymentGuard['afterPaymentFailure']) => C;
  onPaymentResponse: (hook: PocketPaymentGuard['afterPayment']) => C;
  createPaymentPayload: (paymentRequired: never) => Promise<PaymentPayloadLike>;
}

/** A payment held against the balance: reserved before signing, then signed until it settles or expires. */
interface Hold {
  amount: bigint;
  payTo: Address;
  /** The PaymentRequired object of the call that reserved it (one per call under `install`). */
  origin?: object;
  /** The requirements object it was reserved for. */
  requirements?: object;
  /** Until when (ms) a reservation not seen signed stands, unless its call releases it first. */
  until?: number;
  /** Set once signed and checked. */
  nonce?: Hex;
  /** EIP-3009 validBefore, in chain seconds; set once signed. */
  validBefore?: bigint;
}

/** A whole number in canonical decimal: no sign, no leading zeros. */
const DECIMAL = /^(0|[1-9]\d*)$/;
const BYTES32 = /^0x[0-9a-fA-F]{64}$/;
/** Clock skew allowed between the scheme's validBefore and the guard's limit, in seconds. */
const SLACK_SECONDS = 60;
const MIN_POLL_MS = 50;
/** Nonce reads in flight at once: endpoints limit concurrent calls. */
const NONCE_READS_AT_ONCE = 8;
/** Marks a client a guard is installed on. */
const INSTALLED = Symbol.for('pq-vault.pocket-guard');

const sameAddress = (a: string, b: string) => a.toLowerCase() === b.toLowerCase();
const message = (err: unknown) => (err instanceof Error ? err.message : String(err));
const addressOr = (value: unknown): Address =>
  (typeof value === 'string' && isAddress(value, { strict: false }) ? getAddress(value) : String(value)) as Address;
/** A whole number from a bigint or a decimal string, as a checkpoint may hold it after a JSON round trip. */
const wholeNumber = (value: unknown, what: string): bigint => {
  if (typeof value === 'bigint' && value >= 0n) return value;
  if (typeof value === 'string' && DECIMAL.test(value)) return BigInt(value);
  throw new TypeError(`${what} is not a whole number: ${String(value)}`);
};

/**
 * A deep, frozen copy of JSON-like data, such as a PaymentRequired object: hooks that see it cannot change the terms
 * after the guard has checked them. `Object.fromEntries` defines keys such as `__proto__` as plain fields.
 */
function frozenCopy<T>(value: T, ancestors: object[] = []): T {
  if (value === null || typeof value !== 'object') return value;
  if (ancestors.includes(value)) throw new TypeError('the payment terms refer to themselves');
  const inner = [...ancestors, value];
  const copy = Array.isArray(value)
    ? value.map((item) => frozenCopy(item, inner))
    : Object.fromEntries(Object.entries(value).map(([key, field]) => [key, frozenCopy(field, inner)]));
  return Object.freeze(copy) as T;
}

/** The EIP-3009 authorization in a payload of the exact EVM scheme, if it is one. */
function authorizationOf(payload: PaymentPayloadLike | undefined) {
  const authorization = (payload?.payload as { authorization?: unknown } | undefined)?.authorization;
  if (typeof authorization !== 'object' || authorization === null) return undefined;
  const { from, to, value, validAfter, validBefore, nonce } = authorization as Record<string, unknown>;
  const strings = [from, to, value, validAfter, validBefore, nonce].every((field) => typeof field === 'string');
  return strings
    ? ({ from, to, value, validAfter, validBefore, nonce } as Record<
        'from' | 'to' | 'value' | 'validAfter' | 'validBefore' | 'nonce',
        string
      >)
    : undefined;
}

/**
 * Reads the pocket and returns a guard for an x402 client paying from it:
 *
 * ```ts
 * const guard = await createPocketPaymentGuard({ client, pocket, network: 'eip155:8453', maxPerPayment: 50_000n });
 * const fetchWithPayment = wrapFetchWithPayment(fetch, guard.install(new x402Client().register(network, scheme)));
 * ```
 */
export async function createPocketPaymentGuard(options: PocketGuardOptions): Promise<PocketPaymentGuard> {
  const { client, pocket: ref, network, maxPerPayment, payees, onPayment } = options;
  const maxValiditySeconds = options.maxValiditySeconds ?? 300;
  const maxPending = options.maxPending ?? 64;
  const maxPendingPerPayee = options.maxPendingPerPayee ?? 4;
  const waitForRefillMs = options.waitForRefillMs ?? 0;
  const pollMs = options.pollMs ?? 1000;
  for (const [name, value] of [
    ['maxValiditySeconds', maxValiditySeconds],
    ['maxPending', maxPending],
    ['maxPendingPerPayee', maxPendingPerPayee],
    ['pollMs', pollMs],
  ] as const) {
    if (!Number.isSafeInteger(value) || value <= 0) throw new RangeError(`${name} must be a positive whole number`);
  }
  if (!Number.isSafeInteger(waitForRefillMs) || waitForRefillMs < 0) {
    throw new RangeError('waitForRefillMs must be a whole number of milliseconds, 0 or more');
  }
  const pollEveryMs = Math.max(pollMs, MIN_POLL_MS);
  const chainId = await client.getChainId();
  if (network !== `eip155:${chainId}`) {
    throw new Error(`the client reads chain ${chainId}, but the guard is for ${network}`);
  }

  // What an earlier guard held, checked as untrusted input: a negative or empty amount would free budget, and another
  // pocket's holds or block say nothing about this one.
  const restored = options.checkpoint;
  const holds: Hold[] = [];
  let seen: PinnedBlock | undefined;
  if (restored !== undefined) {
    const from = restored.pocket;
    if (
      restored.network !== network ||
      typeof from?.pocketModule !== 'string' ||
      typeof from.safe !== 'string' ||
      typeof from.id !== 'string' ||
      !sameAddress(from.pocketModule, ref.pocketModule) ||
      !sameAddress(from.safe, ref.safe) ||
      from.id.toLowerCase() !== ref.id.toLowerCase()
    ) {
      throw new TypeError('the checkpoint is for another pocket or network');
    }
    if (!Array.isArray(restored.pending) || !Array.isArray(restored.reserved)) {
      throw new TypeError('the checkpoint lists no pending and reserved payments');
    }
    for (const p of restored.pending) {
      if (typeof p.nonce !== 'string' || !BYTES32.test(p.nonce)) throw new TypeError(`the pending payment's nonce ${p.nonce} is not 32 bytes`);
      if (holds.some((hold) => hold.nonce === p.nonce)) throw new TypeError(`the pending payment ${p.nonce} appears twice`);
      const amount = wholeNumber(p.amount, 'a pending payment’s amount');
      if (amount === 0n) throw new TypeError(`the pending payment ${p.nonce} has no amount`);
      holds.push({ nonce: p.nonce, amount, payTo: getAddress(p.payTo), validBefore: wholeNumber(p.validBefore, 'a pending payment’s validBefore') });
    }
    for (const r of restored.reserved) {
      const amount = wholeNumber(r.amount, 'a reserved payment’s amount');
      if (amount === 0n) throw new TypeError('a reserved payment has no amount');
      if (!Number.isSafeInteger(r.until)) throw new TypeError(`a reserved payment’s end ${r.until} is not a time in milliseconds`);
      holds.push({ amount, payTo: getAddress(r.payTo), until: r.until });
    }
    seen = { number: wholeNumber(restored.block.number, 'the checkpoint’s block'), timestamp: wholeNumber(restored.block.timestamp, 'the checkpoint’s block time') };
  }
  const first = await snapshot(client, ref, seen);
  const pocket = first.state;
  seen = first.block;
  if (restored !== undefined && (typeof restored.agent !== 'string' || !sameAddress(restored.agent, pocket.agent))) {
    throw new TypeError(`the checkpoint is for the agent ${restored.agent}, and the pocket's agent is now ${pocket.agent}`);
  }
  if (pocket.token === zeroAddress) throw new Error('the pocket holds the native coin, which x402 exact payments cannot move');
  try {
    await client.readContract({
      address: pocket.token,
      abi: eip3009Abi,
      functionName: 'authorizationState',
      args: [pocket.agent, zeroHash],
    });
  } catch (err) {
    throw new Error(`the pocket's token ${pocket.token} does not answer EIP-3009 authorizationState: ${message(err)}`);
  }

  const drop = (hold: Hold | undefined) => {
    const at = hold ? holds.indexOf(hold) : -1;
    if (at >= 0) holds.splice(at, 1);
  };
  const held = () => holds.reduce((sum, hold) => sum + hold.amount, 0n);
  const reservationFor = (origin: object | undefined, requirements: object | undefined) =>
    holds.find((hold) => hold.nonce === undefined && hold.origin === origin && hold.requirements === requirements);
  /**
   * Keeps holding what was signed, though the guard stops it: the signature exists, and a signer may keep a copy. An
   * EIP-3009 authorization of the pocket's agent is held by its nonce until the chain shows it used or it expires;
   * anything else keeps the reservation, released by no call, until its end.
   */
  const keepSigned = (hold: Hold | undefined, payload: PaymentPayloadLike | undefined) => {
    const auth = authorizationOf(payload);
    if (
      auth &&
      sameAddress(auth.from, pocket.agent) &&
      BYTES32.test(auth.nonce) &&
      isAddress(auth.to, { strict: false }) &&
      DECIMAL.test(auth.value) &&
      BigInt(auth.value) > 0n &&
      DECIMAL.test(auth.validBefore)
    ) {
      if (!holds.some((other) => other.nonce === auth.nonce)) {
        holds.push({ nonce: auth.nonce as Hex, amount: BigInt(auth.value), payTo: getAddress(auth.to), validBefore: BigInt(auth.validBefore) });
      }
      drop(hold);
    } else if (hold) {
      hold.origin = undefined;
      hold.requirements = undefined;
    }
  };

  // Looks at the chain and changes to the holds happen one at a time, so two payments cannot count one balance.
  let tail: Promise<unknown> = Promise.resolve();
  const exclusive = <T>(task: () => Promise<T>): Promise<T> => {
    const run = tail.then(task);
    tail = run.catch(() => undefined);
    return run;
  };

  /** Reads the pocket and clears the holds that expired or settled. Call it inside `exclusive`. */
  const look = async (): Promise<PocketState> => {
    const { state, block } = await snapshot(client, ref, seen);
    if (seen === undefined || block.number > seen.number) seen = block;
    // Expired holds first, by the chain's time (reservations by the wall clock): they need no reads, so a failing read
    // cannot keep them.
    const nowMs = Date.now();
    for (const hold of holds.filter((h) => (h.validBefore !== undefined ? BigInt(state.now) >= h.validBefore : nowMs > (h.until ?? 0)))) {
      drop(hold);
    }
    const signed = holds.filter((hold) => hold.nonce !== undefined);
    for (let i = 0; i < signed.length; i += NONCE_READS_AT_ONCE) {
      const batch = signed.slice(i, i + NONCE_READS_AT_ONCE);
      const used = await Promise.all(
        batch.map((hold) =>
          client.readContract({
            address: pocket.token,
            abi: eip3009Abi,
            functionName: 'authorizationState',
            args: [pocket.agent, hold.nonce],
            blockNumber: block.number,
          }),
        ),
      );
      batch.forEach((hold, j) => used[j] === true && drop(hold));
    }
    return state;
  };

  type Verdict = { ok: true } | { ok: false; reason: string; final: boolean };

  /** Whether the pocket, as just read, can pay `amount` to `payTo` on top of what is held. */
  const judge = (state: PocketState, amount: bigint, payTo: Address): Verdict => {
    if (state.agent !== pocket.agent || state.token !== pocket.token) {
      return { ok: false, final: true, reason: 'the pocket changed its agent or token since the guard was made: make a new guard' };
    }
    if (state.frozen) return { ok: false, final: true, reason: 'the pocket is frozen: no payment until the vault owners unfreeze it' };
    if (holds.length >= maxPending) {
      return { ok: false, final: false, reason: `${holds.length} payments are not settled yet, the most the guard lets out at once` };
    }
    const toPayee = holds.filter((hold) => sameAddress(hold.payTo, payTo)).length;
    if (toPayee >= maxPendingPerPayee) {
      return { ok: false, final: false, reason: `${toPayee} payments to ${payTo} are not settled yet, the most the guard lets out to one payee` };
    }
    const reserved = held();
    if (state.balance - reserved >= amount) return { ok: true };
    const holding = `the pocket holds ${state.balance}${reserved > 0n ? ` with ${reserved} held back for payments not yet settled` : ''}`;
    if (amount > state.cap) {
      return { ok: false, final: true, reason: `${holding}, and the payment of ${amount} is above its cap of ${state.cap}, which no refill exceeds` };
    }
    const next =
      state.refillable > 0n
        ? `a refill of ${state.refillable} is due now`
        : state.windowEndsAt > state.now
          ? `the next window opens in ${state.windowEndsAt - state.now} s`
          : 'the held payments clear once they settle or expire';
    return { ok: false, final: false, reason: `${holding}, the payment needs ${amount}; ${next}` };
  };

  /** Why the pocket may not pay `r` at all, whatever it holds. */
  const allowed = (r: PaymentRequirementsLike): string | undefined => {
    if (r.scheme !== 'exact') return `the guard pays exact payments only, not ${r.scheme}`;
    const method = r.extra?.assetTransferMethod ?? 'eip3009';
    if (method !== 'eip3009') return `the guard pays by EIP-3009 authorization only, not ${String(method)}`;
    if (r.network !== network) return `the payment is on ${r.network}, the pocket on ${network}`;
    if (typeof r.asset !== 'string' || !sameAddress(r.asset, pocket.token)) {
      return `the payment is in ${r.asset}, the pocket holds ${pocket.token}`;
    }
    if (typeof r.amount !== 'string' || !DECIMAL.test(r.amount) || BigInt(r.amount) === 0n) return 'the payment has no amount';
    if (typeof r.payTo !== 'string' || !isAddress(r.payTo, { strict: false })) return `the payee ${r.payTo} is not an address`;
    if (!Number.isSafeInteger(r.maxTimeoutSeconds) || r.maxTimeoutSeconds <= 0) return 'the payment has no validity period';
    if (r.maxTimeoutSeconds > maxValiditySeconds) {
      return `the payment would stay valid for ${r.maxTimeoutSeconds} s, above the limit of ${maxValiditySeconds} s`;
    }
    return limits(BigInt(r.amount), r.payTo);
  };

  /** The per-payment cap and the payee allowlist, for what is asked and again for what is signed. */
  const limits = (amount: bigint, payTo: string): string | undefined => {
    if (maxPerPayment !== undefined && amount > maxPerPayment) return `the payment of ${amount} is above the limit of ${maxPerPayment}`;
    if (payees !== undefined && !payees.some((payee) => sameAddress(payee, payTo))) return `the payee ${payTo} is not allowed`;
    return undefined;
  };

  /** Why a signed payload is not the payment reserved as `hold`, if it is not. */
  const signedProblem = (hold: Hold | undefined, paymentPayload: PaymentPayloadLike): string | undefined => {
    const signed = authorizationOf(paymentPayload);
    const accepted = paymentPayload?.accepted;
    if (!hold) return 'this guard reserved no such payment';
    if (paymentPayload?.x402Version !== 2 || accepted?.scheme !== 'exact' || accepted.network !== network) {
      return 'it is not an x402 v2 exact payment on the pocket’s network';
    }
    if ((accepted.extra?.assetTransferMethod ?? 'eip3009') !== 'eip3009' || !signed) return 'it is not an EIP-3009 transfer authorization';
    if (!sameAddress(String(accepted.asset), pocket.token)) return `it moves ${accepted.asset}, not the pocket’s token`;
    if (!sameAddress(signed.from, pocket.agent)) return `it is signed for ${signed.from}, not the pocket’s agent`;
    if (!isAddress(signed.to, { strict: false }) || !sameAddress(signed.to, hold.payTo)) return `it pays ${signed.to}, not the approved ${hold.payTo}`;
    if (signed.value !== hold.amount.toString()) return `it moves ${signed.value}, not the approved ${hold.amount}`;
    const outOfLimits = limits(hold.amount, signed.to);
    if (outOfLimits) return outOfLimits;
    if (!DECIMAL.test(signed.validAfter) || !DECIMAL.test(signed.validBefore)) return 'its validity is not a number of seconds';
    // By the chain's time, from the newest block read: a fast clock on the agent must not stretch the validity.
    const latest = (seen?.timestamp ?? BigInt(Math.floor(Date.now() / 1000))) + BigInt(maxValiditySeconds + SLACK_SECONDS);
    if (BigInt(signed.validBefore) > latest) {
      return `it stays valid until ${signed.validBefore}, beyond ${maxValiditySeconds} s of the chain's time ${seen?.timestamp} (is the agent's clock ahead?)`;
    }
    if (!BYTES32.test(signed.nonce)) return 'it has no 32-byte nonce';
    if (holds.some((other) => other.nonce === signed.nonce)) return 'its nonce is already held';
    return undefined;
  };

  const guard: PocketPaymentGuard = {
    pocket,
    held,
    checkpoint: () => {
      // A reservation in flight may be signed and sent after this returns: a later guard holds it blindly, for as long
      // as a payment signed from now on could stay valid.
      const reservedUntil = Date.now() + (maxValiditySeconds + SLACK_SECONDS) * 1000;
      return {
        network,
        pocket: { pocketModule: ref.pocketModule, safe: ref.safe, id: ref.id },
        agent: pocket.agent,
        pending: holds
          .filter((hold) => hold.nonce !== undefined)
          .map(({ nonce, amount, payTo, validBefore }) => ({ nonce: nonce as Hex, amount, payTo, validBefore: validBefore as bigint })),
        reserved: holds
          .filter((hold) => hold.nonce === undefined)
          .map(({ amount, payTo, until }) => ({ amount, payTo, until: Math.max(until ?? 0, reservedUntil) })),
        block: { number: (seen as PinnedBlock).number, timestamp: (seen as PinnedBlock).timestamp },
      };
    },

    policy: (x402Version, requirements) => {
      if (x402Version !== 2) return requirements;
      const kept = requirements.filter((r) => allowed(r) === undefined);
      return kept.length > 0 ? kept : requirements;
    },

    beforePayment: async ({ paymentRequired, selectedRequirements: r }) => {
      const version = paymentRequired?.x402Version;
      if (version !== 2) return { abort: true, reason: `the guard pays x402 v2 payments only, not version ${version}` };
      const refused = allowed(r);
      if (refused) return { abort: true, reason: refused };
      // The terms, taken now: a hook may change the requirements object while this call waits.
      const amount = BigInt(r.amount);
      const payTo = getAddress(r.payTo);
      const deadline = Date.now() + waitForRefillMs;
      for (;;) {
        const verdict = await exclusive(async (): Promise<Verdict> => {
          let state: PocketState;
          try {
            state = await look();
          } catch (err) {
            return { ok: false, final: missingPocket(err), reason: `the pocket could not be read: ${message(err)}` };
          }
          const verdict = judge(state, amount, payTo);
          if (verdict.ok) {
            holds.push({
              amount,
              payTo,
              origin: paymentRequired,
              requirements: r,
              until: Date.now() + (maxValiditySeconds + SLACK_SECONDS) * 1000,
            });
          }
          return verdict;
        });
        if (verdict.ok) return;
        if (verdict.final || Date.now() >= deadline) return { abort: true, reason: verdict.reason };
        await new Promise((resolve) => setTimeout(resolve, Math.min(pollEveryMs, Math.max(0, deadline - Date.now()))));
      }
    },

    afterPaymentCreation: async ({ paymentRequired, selectedRequirements, paymentPayload }) => {
      const hold = reservationFor(paymentRequired, selectedRequirements);
      const problem = signedProblem(hold, paymentPayload);
      if (problem || !hold) {
        keepSigned(hold, paymentPayload);
        throw new Error(`the pocket guard stopped a signed payment: ${problem}`);
      }
      const signed = authorizationOf(paymentPayload) as NonNullable<ReturnType<typeof authorizationOf>>;
      // From now on only the chain clears it: no call's failure releases a signed payment.
      Object.assign(hold, { nonce: signed.nonce as Hex, validBefore: BigInt(signed.validBefore) });
      Object.assign(hold, { until: undefined, origin: undefined, requirements: undefined });
    },

    afterPaymentFailure: async ({ paymentRequired, selectedRequirements }) => {
      drop(reservationFor(paymentRequired, selectedRequirements));
    },

    afterPayment: async ({ paymentPayload, requirements: r, settleResponse, paymentRequired, error }) => {
      let signed: ReturnType<typeof authorizationOf> = undefined;
      try {
        const auth = authorizationOf(paymentPayload);
        signed = auth;
        // A payment of the agent's from this pocket that went out without the guard's check (possible only without
        // `install`) still counts until it settles or expires.
        if (
          auth &&
          paymentPayload?.accepted?.network === network &&
          sameAddress(String(paymentPayload.accepted.asset), pocket.token) &&
          sameAddress(auth.from, pocket.agent) &&
          isAddress(auth.to, { strict: false }) &&
          BYTES32.test(auth.nonce) &&
          DECIMAL.test(auth.value) &&
          BigInt(auth.value) > 0n &&
          DECIMAL.test(auth.validBefore) &&
          BigInt(auth.validBefore) > (seen?.timestamp ?? 0n) &&
          !holds.some((hold) => hold.nonce === auth.nonce)
        ) {
          holds.push({ nonce: auth.nonce as Hex, amount: BigInt(auth.value), payTo: getAddress(auth.to), validBefore: BigInt(auth.validBefore) });
        }
      } catch {
        // Accounting is best effort here; the response must reach the caller.
      }
      if (!onPayment) return;
      let record: PaymentRecord;
      try {
        const settled = settleResponse?.success === true;
        const transaction = settleResponse?.transaction;
        const errorReason = settleResponse?.errorReason;
        record = {
          settled,
          amount:
            signed && DECIMAL.test(signed.value)
              ? BigInt(signed.value)
              : typeof r?.amount === 'string' && DECIMAL.test(r.amount)
                ? BigInt(r.amount)
                : 0n,
          payTo: addressOr(signed?.to ?? r?.payTo),
          asset: addressOr(paymentPayload?.accepted?.asset ?? r?.asset),
          network: String(r?.network ?? paymentPayload?.accepted?.network),
          nonce: signed && BYTES32.test(signed.nonce) ? (signed.nonce as Hex) : undefined,
          transaction: typeof transaction === 'string' && BYTES32.test(transaction) ? (transaction as Hex) : undefined,
          reason: settled
            ? undefined
            : typeof errorReason === 'string' && errorReason
              ? errorReason
              : (error?.message ?? (paymentRequired ? 'the merchant refused the payment' : 'not settled')),
        };
      } catch {
        return;
      }
      try {
        Promise.resolve(onPayment(record)).catch(() => {});
      } catch {
        // The payment went through; a failing report must not lose the response.
      }
    },

    install<C extends GuardableClient<C>>(x402: C): C {
      const marked = x402 as C & { [INSTALLED]?: PocketPaymentGuard };
      if (marked[INSTALLED] === guard) return x402;
      if (marked[INSTALLED] !== undefined) throw new Error('another pocket guard is installed on this client');
      // x402Client runs these hooks in the order they were registered: one before the guard's that fails after signing
      // would keep the signature from the guard.
      const earlier = (x402 as { afterPaymentCreationHooks?: unknown }).afterPaymentCreationHooks;
      if (Array.isArray(earlier) && earlier.length > 0) {
        throw new Error('install the pocket guard before registering other afterPaymentCreation hooks on this client');
      }
      const client = x402
        .registerPolicy(guard.policy)
        .onBeforePaymentCreation(guard.beforePayment)
        .onAfterPaymentCreation(guard.afterPaymentCreation)
        .onPaymentCreationFailure(guard.afterPaymentFailure)
        .onPaymentResponse(guard.afterPayment);
      const guardable: GuardableClient<C> = client;
      const create = guardable.createPaymentPayload.bind(client);
      // Every payload the client hands out must be one the guard checked and holds. A call that ends releases only
      // the reservations it made that were never seen signed; signed payments wait for the chain.
      guardable.createPaymentPayload = async (paymentRequired: never): Promise<PaymentPayloadLike> => {
        const call = frozenCopy(paymentRequired as object); // one object per call: the hooks' paymentRequired
        const release = () => {
          for (const hold of holds.filter((h) => h.nonce === undefined && h.origin === call)) drop(hold);
        };
        let payload: PaymentPayloadLike;
        try {
          payload = await create(call as never);
        } catch (err) {
          release();
          throw err;
        }
        const signed = authorizationOf(payload);
        const hold = signed && holds.find((h) => h.nonce !== undefined && h.nonce === signed.nonce);
        if (
          !signed ||
          !hold ||
          !sameAddress(signed.from, pocket.agent) ||
          !sameAddress(signed.to, hold.payTo) ||
          signed.value !== hold.amount.toString() ||
          signed.validBefore !== String(hold.validBefore)
        ) {
          keepSigned(undefined, payload);
          release();
          throw new Error('the pocket guard stopped a payment it did not check');
        }
        // Checked and held, perhaps in an inner call such as a failure hook's retry: a nonce settles once, so one hold
        // covers it wherever it was taken, and stays until the chain clears it.
        release();
        return payload;
      };
      Object.defineProperty(client, INSTALLED, { value: guard });
      return client;
    },
  };
  return guard;
}
