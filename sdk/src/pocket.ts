// Helpers for an agent that pays from its pocket: read the pocket on chain, and guard the agent's x402 signer so that
// it signs no payment the pocket cannot make (wrong chain or token, frozen, short) or should not make (above a
// per-payment limit, to a payee outside an allowlist, valid for too long). Payments still go through the stock x402
// client and scheme. The x402 types are described here by the fields used, so the SDK does not depend on the x402
// packages.
//
// The guard expects merchants, hooks and retries to do anything. It is the agent's signer for x402: the stock client
// and its exact EVM scheme run unchanged, and the scheme gets `guard.signer` in place of the agent's key. That signer
// signs only EIP-3009 transfer authorizations (USDC's transferWithAuthorization) from the pocket's agent in the
// pocket's token, for the token's own EIP-712 domain, and for each one:
// - checks what is signed, not what was asked: the payee against an allowlist, the amount against a per-payment
//   limit, and the validity, by the chain's time, against `maxValiditySeconds`;
// - reads the pocket afresh and counts what it already holds, one payment at a time, so payments made at once cannot
//   count one balance, and refuses what the pocket cannot pay (frozen, short, above its cap);
// - holds it from before it is signed until the chain shows the authorization used or it expires: a merchant that
//   keeps a signed payment, says it failed, or never settles cannot make the guard sign beyond the balance, and
//   neither can a hook, an extension, a recovery path or a signer that keeps what it signs;
// - caps how many authorizations may be outstanding, in all and per payee address.
// Everything that reaches the key through the guard's signer is guarded; code that holds the key itself is not, and
// the pocket's on-chain cap bounds what any agent key can lose. What the guard holds lives in the guard: use one
// long-lived guard per agent key, and carry `checkpoint()` over a restart.
import {
  type Address,
  type BlockTag,
  type Hex,
  domainSeparator,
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

/** The fields of an x402 v2 payment requirement the guard's policy reads. */
export interface PaymentRequirementsLike {
  scheme: string;
  network: string;
  asset: string;
  amount: string;
  payTo: string;
  maxTimeoutSeconds: number;
  extra?: Record<string, unknown>;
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

/** A transfer authorization the guard let the agent sign, held until the chain shows it used or it expires. */
export interface PendingPayment {
  nonce: Hex;
  amount: bigint;
  payTo: Address;
  /** EIP-3009 validBefore, in chain seconds. */
  validBefore: bigint;
}

/**
 * What a guard must remember across a restart: the pocket it guards, the authorizations it holds back and the
 * newest block it has read.
 */
export interface GuardCheckpoint {
  network: string;
  pocket: PocketRef;
  agent: Address;
  pending: PendingPayment[];
  block: { number: bigint; timestamp: bigint };
}

/** EIP-712 typed data, as the x402 exact EVM scheme hands it to its signer. */
export interface TypedDataLike {
  domain: Record<string, unknown>;
  types: Record<string, unknown>;
  primaryType: string;
  message: Record<string, unknown>;
}

/** The agent's key: a viem account, or any signer with the agent's address and `signTypedData`. */
export interface AgentSigner {
  readonly address: Address;
  signTypedData(typedData: TypedDataLike): Promise<Hex>;
}

/** What the guard hands the x402 scheme in place of the agent's key: an x402 `ClientEvmSigner`. */
export interface GuardedSigner {
  readonly address: Address;
  signTypedData(typedData: TypedDataLike): Promise<Hex>;
}

/** Why the guard would not sign. `final` when waiting cannot help: frozen, above the cap, outside the limits. */
export class PocketGuardRefusal extends Error {
  readonly reason: string;
  readonly final: boolean;

  constructor(reason: string, final: boolean) {
    super(`the pocket guard will not sign this payment: ${reason}`);
    this.name = 'PocketGuardRefusal';
    this.reason = reason;
    this.final = final;
  }
}

export interface PocketGuardOptions {
  client: PocketReader;
  pocket: PocketRef;
  /** The CAIP-2 network of the pocket's chain, such as `eip155:8453`. It must be the chain `client` reads. */
  network: string;
  /**
   * The agent's key, which must be the pocket's agent. The guard signs with it only what passes: give the x402
   * scheme `guard.signer`, never this.
   */
  signer: AgentSigner;
  /** The largest payment, in the token's smallest units. */
  maxPerPayment?: bigint;
  /** Pay these addresses only. */
  payees?: readonly Address[];
  /**
   * The longest an authorization may stay valid, by the chain's time, in seconds (plus a minute of clock skew). A
   * merchant that never settles keeps a payment held about this long. Default 300.
   */
  maxValiditySeconds?: number;
  /** The most authorizations outstanding at once (signed, not yet settled or expired). Default 64. */
  maxPending?: number;
  /**
   * The most authorizations outstanding at once to one payee address. Default 4. It keeps a payee that never settles
   * from taking every slot, but a merchant names the payee in each 402 and can name a new one each time: only
   * `payees` stops that, and `maxPending` bounds it.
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
  /**
   * Saves what the guard holds, so that a crash cannot lose it: called with a fresh checkpoint after each authorization
   * is held and before it is signed, one at a time. If it throws, the authorization is released and nothing is signed.
   */
  persist?: (checkpoint: GuardCheckpoint) => void | Promise<void>;
  /**
   * Called for every x402 v2 payment that went out, settled or not, once `install`ed (x402 runs no response hooks for
   * v1). What it throws is ignored.
   */
  onPayment?: (payment: PaymentRecord) => void | Promise<void>;
}

export interface PocketPaymentGuard {
  /** The pocket as read when the guard was made. */
  readonly pocket: PocketState;
  /**
   * The signer to give the x402 scheme in place of the agent's key, as in `new ExactEvmScheme(guard.signer)`. It signs
   * EIP-3009 transfer authorizations from the pocket's agent in the pocket's token only, each against a fresh read of
   * the pocket and what is already held, and holds each one until the chain shows it used or it expires. Anything
   * else it refuses with a PocketGuardRefusal, whatever asks: the client, a hook, an extension, a retry.
   */
  readonly signer: GuardedSigner;
  /** What the guard holds back now: authorizations signed and not yet settled or expired. */
  readonly held: () => bigint;
  /** What to give a later guard as `checkpoint`: the authorizations held back now and the newest block read. */
  readonly checkpoint: () => GuardCheckpoint;
  /**
   * An x402 PaymentPolicy: keeps the requirements this pocket may pay (its network and token, within the limits), so
   * the client picks one the signer will sign. If none qualifies it keeps them all, for the signer to refuse with
   * the reason.
   */
  readonly policy: <R extends PaymentRequirementsLike>(x402Version: number, requirements: R[]) => R[];
  /** An x402 onPaymentResponse hook: reports each payment to `onPayment`. Never throws. */
  readonly afterPayment: (context: {
    paymentPayload: PaymentPayloadLike;
    requirements: PaymentRequirementsLike;
    settleResponse?: { success: boolean; transaction?: string; errorReason?: string };
    paymentRequired?: unknown;
    error?: Error;
  }) => Promise<void>;
  /** Registers the policy and the response hook on an x402Client and returns it. The signer is what protects. */
  install<C extends GuardableClient<C>>(client: C): C;
}

/** The x402Client members `install` uses (properties, so that their hook types are checked strictly). */
export interface GuardableClient<C> {
  registerPolicy: (policy: PocketPaymentGuard['policy']) => C;
  onPaymentResponse: (hook: PocketPaymentGuard['afterPayment']) => C;
}

/** An authorization held against the balance. */
interface Hold {
  nonce: Hex;
  amount: bigint;
  payTo: Address;
  /** EIP-3009 validBefore, in chain seconds. */
  validBefore: bigint;
}

/** A whole number in canonical decimal: no sign, no leading zeros. */
const DECIMAL = /^(0|[1-9]\d*)$/;
const BYTES32 = /^0x[0-9a-fA-F]{64}$/;
/** Clock skew allowed between the agent and the chain, in seconds. */
const SLACK_SECONDS = 60;
const MIN_POLL_MS = 50;
/** Nonce reads in flight at once: endpoints limit concurrent calls. */
const NONCE_READS_AT_ONCE = 8;
/** Marks a client a guard is installed on. */
const INSTALLED = Symbol.for('pq-vault.pocket-guard');
/** EIP-3009's TransferWithAuthorization, field by field: what the token hashes, so what the guard signs. */
const AUTHORIZATION_TYPE = [
  { name: 'from', type: 'address' },
  { name: 'to', type: 'address' },
  { name: 'value', type: 'uint256' },
  { name: 'validAfter', type: 'uint256' },
  { name: 'validBefore', type: 'uint256' },
  { name: 'nonce', type: 'bytes32' },
] as const;
const domainSeparatorAbi = parseAbi(['function DOMAIN_SEPARATOR() view returns (bytes32)']);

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
/** A uint256 field of typed data: a bigint, as the scheme signs it, or a decimal string or safe integer. */
const uint = (value: unknown): bigint | undefined =>
  typeof value === 'bigint'
    ? value >= 0n
      ? value
      : undefined
    : typeof value === 'string' && DECIMAL.test(value)
      ? BigInt(value)
      : typeof value === 'number' && Number.isSafeInteger(value) && value >= 0
        ? BigInt(value)
        : undefined;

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
 * Reads the pocket and returns a guard whose signer pays x402 merchants from it:
 *
 * ```ts
 * const guard = await createPocketPaymentGuard({ client, pocket, network: 'eip155:8453', signer: agentAccount });
 * const x402 = guard.install(new x402Client().register(network, new ExactEvmScheme(guard.signer)));
 * const fetchWithPayment = wrapFetchWithPayment(fetch, x402);
 * ```
 */
export async function createPocketPaymentGuard(options: PocketGuardOptions): Promise<PocketPaymentGuard> {
  const { client, pocket: ref, network, signer, maxPerPayment, payees, persist, onPayment } = options;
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
  if (maxPerPayment !== undefined && (typeof maxPerPayment !== 'bigint' || maxPerPayment < 0n)) {
    throw new TypeError('maxPerPayment must be a bigint of 0 or more');
  }
  if (payees !== undefined && (!Array.isArray(payees) || payees.some((p) => typeof p !== 'string' || !isAddress(p, { strict: false })))) {
    throw new TypeError('payees must be a list of addresses');
  }
  if (typeof signer?.address !== 'string' || typeof signer.signTypedData !== 'function') {
    throw new TypeError("signer must be the agent's key: an account with an address and signTypedData");
  }
  if (persist !== undefined && typeof persist !== 'function') throw new TypeError('persist must be a function');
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
    if (restored.network === undefined && from === undefined) {
      throw new TypeError('the checkpoint names no network and pocket (an older format?): add network, pocket and agent to keep its holds');
    }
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
    if (!Array.isArray(restored.pending)) throw new TypeError('the checkpoint lists no pending payments');
    for (const p of restored.pending) {
      if (typeof p.nonce !== 'string' || !BYTES32.test(p.nonce)) throw new TypeError(`the pending payment's nonce ${p.nonce} is not 32 bytes`);
      const nonce = p.nonce.toLowerCase() as Hex;
      if (holds.some((hold) => hold.nonce === nonce)) throw new TypeError(`the pending payment ${p.nonce} appears twice`);
      const amount = wholeNumber(p.amount, 'a pending payment’s amount');
      if (amount === 0n) throw new TypeError(`the pending payment ${p.nonce} has no amount`);
      holds.push({ nonce, amount, payTo: getAddress(p.payTo), validBefore: wholeNumber(p.validBefore, 'a pending payment’s validBefore') });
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
  if (!sameAddress(signer.address, pocket.agent)) {
    throw new Error(`the signer is ${signer.address}, but the pocket's agent is ${pocket.agent}`);
  }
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
  // The token's EIP-712 domain, to refuse an authorization for another domain: it could never settle, only stay held.
  let tokenDomain: Hex;
  try {
    tokenDomain = (await client.readContract({ address: pocket.token, abi: domainSeparatorAbi, functionName: 'DOMAIN_SEPARATOR' })) as Hex;
  } catch (err) {
    throw new Error(`the pocket's token ${pocket.token} does not answer DOMAIN_SEPARATOR, which the guard checks every authorization against: ${message(err)}`);
  }
  if (typeof tokenDomain !== 'string' || !BYTES32.test(tokenDomain)) {
    throw new Error(`the pocket's token ${pocket.token} answers DOMAIN_SEPARATOR with ${String(tokenDomain)}`);
  }

  const drop = (hold: Hold) => {
    const at = holds.indexOf(hold);
    if (at >= 0) holds.splice(at, 1);
  };
  const held = () => holds.reduce((sum, hold) => sum + hold.amount, 0n);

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
    // Expired holds first, by the chain's time: they need no reads, so a failing read cannot keep them.
    for (const hold of holds.filter((h) => BigInt(state.now) >= h.validBefore)) drop(hold);
    const pending = [...holds]; // a copy: dropping from `holds` must not shift the batches
    for (let i = 0; i < pending.length; i += NONCE_READS_AT_ONCE) {
      const batch = pending.slice(i, i + NONCE_READS_AT_ONCE);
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

  /** The per-payment cap and the payee allowlist. */
  const limits = (amount: bigint, payTo: string): string | undefined => {
    if (maxPerPayment !== undefined && amount > maxPerPayment) return `the payment of ${amount} is above the limit of ${maxPerPayment}`;
    if (payees !== undefined && !payees.some((payee) => sameAddress(payee, payTo))) return `the payee ${payTo} is not allowed`;
    return undefined;
  };

  /** Why the pocket may not pay `r` at all, whatever it holds: what the policy filters on. */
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

  type Terms = { amount: bigint; payTo: Address; validBefore: bigint; nonce: Hex; typedData: TypedDataLike };

  /**
   * The authorization `typedData` asks for, rebuilt from the fields checked here, so that what is signed is exactly
   * what was checked; or why the guard signs no such thing.
   */
  const termsOf = (typedData: TypedDataLike): Terms | string => {
    if (typedData?.primaryType !== 'TransferWithAuthorization') {
      return `it signs EIP-3009 transfer authorizations only, not ${String(typedData?.primaryType)}`;
    }
    const declared = (typedData.types as Record<string, unknown> | undefined)?.TransferWithAuthorization;
    const fields = Array.isArray(declared) ? (declared as { name?: unknown; type?: unknown }[]) : [];
    if (fields.length !== AUTHORIZATION_TYPE.length || fields.some((f, i) => f?.name !== AUTHORIZATION_TYPE[i].name || f?.type !== AUTHORIZATION_TYPE[i].type)) {
      return 'it is not typed as EIP-3009’s TransferWithAuthorization';
    }
    const { name, version, chainId: domainChain, verifyingContract } = (typedData.domain ?? {}) as Record<string, unknown>;
    if (typeof name !== 'string' || typeof version !== 'string') return 'its EIP-712 domain names no token';
    if (uint(domainChain) !== BigInt(chainId)) return `it is for chain ${String(domainChain)}, the pocket on ${chainId}`;
    if (typeof verifyingContract !== 'string' || !sameAddress(verifyingContract, pocket.token)) {
      return `it moves ${String(verifyingContract)}, not the pocket’s token ${pocket.token}`;
    }
    const domain = { name, version, chainId, verifyingContract: pocket.token };
    if (domainSeparator({ domain }).toLowerCase() !== tokenDomain.toLowerCase()) {
      return `its EIP-712 domain (${name}, version ${version}) is not the token’s, so it could never settle`;
    }
    const { from, to, value, validAfter, validBefore, nonce } = (typedData.message ?? {}) as Record<string, unknown>;
    if (typeof from !== 'string' || !sameAddress(from, pocket.agent)) return `it is from ${String(from)}, not the pocket’s agent`;
    if (typeof to !== 'string' || !isAddress(to, { strict: false })) return `the payee ${String(to)} is not an address`;
    const amount = uint(value);
    const after = uint(validAfter);
    const before = uint(validBefore);
    if (amount === undefined || amount === 0n) return 'it moves nothing';
    if (after === undefined || before === undefined) return 'its validity is not a number of seconds';
    if (typeof nonce !== 'string' || !BYTES32.test(nonce)) return 'it has no 32-byte nonce';
    const outOfLimits = limits(amount, to);
    if (outOfLimits) return outOfLimits;
    const payTo = getAddress(to);
    const key = nonce.toLowerCase() as Hex; // one nonce, however it is spelled
    return {
      amount,
      payTo,
      validBefore: before,
      nonce: key,
      typedData: {
        domain,
        types: { TransferWithAuthorization: AUTHORIZATION_TYPE.map((field) => ({ ...field })) },
        primaryType: 'TransferWithAuthorization',
        message: { from: pocket.agent, to: payTo, value: amount, validAfter: after, validBefore: before, nonce: key },
      },
    };
  };

  function checkpoint(): GuardCheckpoint {
    return {
      network,
      pocket: { pocketModule: ref.pocketModule, safe: ref.safe, id: ref.id },
      agent: pocket.agent,
      pending: holds.map(({ nonce, amount, payTo, validBefore }) => ({ nonce, amount, payTo, validBefore })),
      block: { number: (seen as PinnedBlock).number, timestamp: (seen as PinnedBlock).timestamp },
    };
  }

  const sign = async (typedData: TypedDataLike): Promise<Hex> => {
    const terms = termsOf(typedData);
    if (typeof terms === 'string') throw new PocketGuardRefusal(terms, true);
    const deadline = Date.now() + waitForRefillMs;
    for (;;) {
      const verdict = await exclusive(async (): Promise<Verdict> => {
        let state: PocketState;
        try {
          state = await look();
        } catch (err) {
          return { ok: false, final: missingPocket(err), reason: `the pocket could not be read: ${message(err)}` };
        }
        // By the chain's time: the agent's clock must neither stretch the validity nor sign what is already void.
        const now = BigInt(state.now);
        if (terms.validBefore <= now) {
          return { ok: false, final: true, reason: `it would be void at once: valid before ${terms.validBefore}, and the chain's time is ${now} (is the agent's clock behind?)` };
        }
        if (terms.validBefore > now + BigInt(maxValiditySeconds + SLACK_SECONDS)) {
          return { ok: false, final: true, reason: `it would stay valid until ${terms.validBefore}, beyond ${maxValiditySeconds} s of the chain's time ${now} (is the agent's clock ahead?)` };
        }
        if (holds.some((hold) => hold.nonce === terms.nonce)) return { ok: false, final: true, reason: 'its nonce is already held' };
        const verdict = judge(state, terms.amount, terms.payTo);
        if (!verdict.ok) return verdict;
        const hold: Hold = { nonce: terms.nonce, amount: terms.amount, payTo: terms.payTo, validBefore: terms.validBefore };
        holds.push(hold);
        if (persist) {
          try {
            await persist(checkpoint());
          } catch (err) {
            drop(hold);
            return { ok: false, final: false, reason: `what the guard holds could not be saved: ${message(err)}` };
          }
        }
        return verdict;
      });
      if (verdict.ok) break;
      if (verdict.final || Date.now() >= deadline) throw new PocketGuardRefusal(verdict.reason, verdict.final);
      await new Promise((resolve) => setTimeout(resolve, Math.min(pollEveryMs, Math.max(0, deadline - Date.now()))));
    }
    // Held before it is signed: whatever becomes of the signature (a signer that fails after signing, a payload never
    // sent, a merchant that keeps it), only the chain clears the hold, when the nonce is used or the time is up.
    return signer.signTypedData(terms.typedData);
  };

  const guard: PocketPaymentGuard = {
    pocket,
    signer: { address: pocket.agent, signTypedData: sign },
    held,
    checkpoint,

    policy: (x402Version, requirements) => {
      if (x402Version !== 2) return requirements;
      const kept = requirements.filter((r) => allowed(r) === undefined);
      return kept.length > 0 ? kept : requirements;
    },

    afterPayment: async ({ paymentPayload, requirements: r, settleResponse, paymentRequired, error }) => {
      // Reporting only: what the guard holds is exactly what its signer signed. A payment signed with the key some
      // other way is out of its reach, and a payload reported here proves nothing about the chain.
      let signed: ReturnType<typeof authorizationOf> = undefined;
      try {
        signed = authorizationOf(paymentPayload);
      } catch {
        signed = undefined;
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
      const client = x402.registerPolicy(guard.policy).onPaymentResponse(guard.afterPayment);
      Object.defineProperty(client, INSTALLED, { value: guard });
      return client;
    },
  };
  return guard;
}
