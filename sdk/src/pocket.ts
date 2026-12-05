// Helpers for an agent that pays from its pocket: read the pocket on chain, and guard an x402 client so that it
// signs no payment the pocket cannot make (wrong chain or token, frozen, short) or should not make (above a
// per-payment limit, to a payee outside an allowlist, valid for too long). Payments still go through the stock x402
// client; the guard plugs into its policy and hooks. The x402 types are described here by the fields used, so the SDK
// does not depend on the x402 packages.
//
// The guard expects merchants to be hostile. It pays only x402 v2 `exact` payments made by EIP-3009 transfer
// authorization (USDC's transferWithAuthorization) in the pocket's token, and:
// - checks each payment twice: before the client signs it, and once signed, against what it approved, its limits
//   and a fresh read of the pocket, before the client may send it;
// - holds back every payment that passes until the chain shows the authorization used or the authorization expires,
//   so a merchant that keeps a signed payment, or says it failed, cannot make the guard sign beyond the balance;
// - caps how long a signed payment stays valid (`maxValiditySeconds`), since the merchant picks it;
// - with `install`, refuses any payload the client returns that it did not check, such as one a failure hook
//   recovered or a later hook replaced;
// - never throws from the response hook, which runs after the payment went through.
// Holds live in the guard: use one long-lived guard per agent key, and carry `pending()` over a restart. The pocket's
// on-chain cap bounds what any agent key can lose, guard or not.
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
  if (latest.number === null) throw new Error('the RPC endpoint returned a block without a number');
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
   * The guard holds a payment back for at most this long when the merchant never settles it. Default 300.
   */
  maxValiditySeconds?: number;
  /** The most signed payments outstanding at once, settled or expired ones not counted. Default 16. */
  maxPending?: number;
  /** Payments a guard for this pocket signed before, from its `pending()`, such as before a restart. */
  pending?: readonly PendingPayment[];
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
  /** What the guard holds back now for signed payments that have not settled or expired. */
  readonly held: () => bigint;
  /** The signed payments held back now: keep them to give a later guard as `pending`. */
  readonly pending: () => PendingPayment[];
  /**
   * An x402 PaymentPolicy: keeps the requirements this pocket may pay (its network and token, within the limits). If
   * none qualifies it keeps them all, so that `beforePayment` refuses with the reason.
   */
  readonly policy: <R extends PaymentRequirementsLike>(x402Version: number, requirements: R[]) => R[];
  /** An x402 onBeforePaymentCreation hook: refuses, before anything is signed, what the pocket cannot pay now. */
  readonly beforePayment: (context: {
    paymentRequired: PaymentRequiredLike;
    selectedRequirements: PaymentRequirementsLike;
  }) => Promise<void | Abort>;
  /**
   * An x402 onAfterPaymentCreation hook: checks the signed payment against what was approved, the limits and a fresh
   * read of the pocket, and holds it back; throws, so that the client sends nothing, when it does not pass.
   */
  readonly afterPaymentCreation: (context: {
    paymentRequired: PaymentRequiredLike;
    selectedRequirements: PaymentRequirementsLike;
    paymentPayload: PaymentPayloadLike;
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
   * guard did not check. Returns the client.
   */
  install<C extends GuardableClient<C>>(client: C): C;
}

/** The x402Client members `install` uses (properties, so that their hook types are checked strictly). */
export interface GuardableClient<C> {
  registerPolicy: (policy: PocketPaymentGuard['policy']) => C;
  onBeforePaymentCreation: (hook: PocketPaymentGuard['beforePayment']) => C;
  onAfterPaymentCreation: (hook: PocketPaymentGuard['afterPaymentCreation']) => C;
  onPaymentResponse: (hook: PocketPaymentGuard['afterPayment']) => C;
  createPaymentPayload: (paymentRequired: never) => Promise<PaymentPayloadLike>;
}

/** A signed payment held against the balance until it settles or can no longer settle. */
interface Hold extends PendingPayment {
  /** The PaymentRequired object of the createPaymentPayload call that signed it, under `install`. */
  origin?: object;
}

const DECIMAL = /^\d+$/;
const BYTES32 = /^0x[0-9a-fA-F]{64}$/;
/** Clock skew allowed between the scheme's validBefore and the guard's limit, in seconds. */
const SLACK_SECONDS = 60;
const MIN_POLL_MS = 50;
/** Nonce reads in flight at once: endpoints limit concurrent calls. */
const NONCE_READS_AT_ONCE = 8;

const sameAddress = (a: string, b: string) => a.toLowerCase() === b.toLowerCase();
const message = (err: unknown) => (err instanceof Error ? err.message : String(err));
const addressOr = (value: unknown): Address =>
  (typeof value === 'string' && isAddress(value, { strict: false }) ? getAddress(value) : String(value)) as Address;
const wallClock = () => BigInt(Math.floor(Date.now() / 1000));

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
  const maxPending = options.maxPending ?? 16;
  const waitForRefillMs = options.waitForRefillMs ?? 0;
  const pollMs = Math.max(options.pollMs ?? 1000, MIN_POLL_MS);
  if (!Number.isSafeInteger(maxValiditySeconds) || maxValiditySeconds <= 0) {
    throw new RangeError('maxValiditySeconds must be a positive whole number of seconds');
  }
  if (!Number.isSafeInteger(maxPending) || maxPending <= 0) throw new RangeError('maxPending must be a positive whole number');
  const chainId = await client.getChainId();
  if (network !== `eip155:${chainId}`) {
    throw new Error(`the client reads chain ${chainId}, but the guard is for ${network}`);
  }
  const first = await snapshot(client, ref);
  const pocket = first.state;
  let seen = first.block;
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

  const holds: Hold[] = (options.pending ?? []).map((p) => {
    if (!BYTES32.test(p.nonce)) throw new TypeError(`the pending payment's nonce ${p.nonce} is not 32 bytes`);
    // BigInt() also takes the decimal strings a JSON copy of `pending()` holds.
    return { nonce: p.nonce, amount: BigInt(p.amount), payTo: getAddress(p.payTo), validBefore: BigInt(p.validBefore) };
  });
  const drop = (hold: Hold | undefined) => {
    const at = hold ? holds.indexOf(hold) : -1;
    if (at >= 0) holds.splice(at, 1);
  };
  const held = () => holds.reduce((sum, hold) => sum + hold.amount, 0n);
  /** The terms each requirements object was approved with, to compare with what gets signed. */
  const approvals = new WeakMap<object, { amount: bigint; payTo: Address }>();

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
    if (block.number > seen.number) seen = block;
    // Expired holds first, by the chain's time: they need no reads, so a failing read cannot keep them.
    for (const hold of holds.filter((h) => BigInt(state.now) >= h.validBefore)) drop(hold);
    const live = [...holds];
    for (let i = 0; i < live.length; i += NONCE_READS_AT_ONCE) {
      const batch = live.slice(i, i + NONCE_READS_AT_ONCE);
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

  /** Whether the pocket, as just read, can pay `amount` on top of what is held. */
  const judge = (state: PocketState, amount: bigint): Verdict => {
    if (state.agent !== pocket.agent || state.token !== pocket.token) {
      return { ok: false, final: true, reason: 'the pocket changed its agent or token since the guard was made: make a new guard' };
    }
    if (state.frozen) return { ok: false, final: true, reason: 'the pocket is frozen: no payment until the vault owners unfreeze it' };
    if (holds.length >= maxPending) {
      return { ok: false, final: false, reason: `${holds.length} signed payments are not settled yet, the most the guard lets out at once` };
    }
    const reserved = held();
    if (state.balance - reserved >= amount) return { ok: true };
    const holding = `the pocket holds ${state.balance}${reserved > 0n ? ` with ${reserved} held back for signed payments not yet settled` : ''}`;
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

  /** One look at the chain and a verdict; a failed read is a refusal that may pass later. */
  const check = async (amount: bigint): Promise<Verdict> => {
    try {
      return judge(await look(), amount);
    } catch (err) {
      return { ok: false, final: missingPocket(err), reason: `the pocket could not be read: ${message(err)}` };
    }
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
    const amount = BigInt(r.amount);
    if (maxPerPayment !== undefined && amount > maxPerPayment) {
      return `the payment of ${amount} is above the limit of ${maxPerPayment}`;
    }
    if (payees !== undefined && !payees.some((payee) => sameAddress(payee, r.payTo))) {
      return `the payee ${r.payTo} is not allowed`;
    }
    return undefined;
  };

  /** Why a signed payload is not the payment approved for `r`, if it is not. */
  const signedProblem = (r: PaymentRequirementsLike, paymentPayload: PaymentPayloadLike): string | undefined => {
    const approved = approvals.get(r);
    const signed = authorizationOf(paymentPayload);
    const accepted = paymentPayload?.accepted;
    if (!approved) return 'this guard approved no such payment';
    if (paymentPayload?.x402Version !== 2 || accepted?.scheme !== 'exact' || accepted.network !== network) {
      return 'it is not an x402 v2 exact payment on the pocket’s network';
    }
    if ((accepted.extra?.assetTransferMethod ?? 'eip3009') !== 'eip3009' || !signed) return 'it is not an EIP-3009 transfer authorization';
    if (!sameAddress(String(accepted.asset), pocket.token)) return `it moves ${accepted.asset}, not the pocket’s token`;
    if (!sameAddress(signed.from, pocket.agent)) return `it is signed for ${signed.from}, not the pocket’s agent`;
    if (!sameAddress(signed.to, approved.payTo)) return `it pays ${signed.to}, not the approved ${approved.payTo}`;
    if (signed.value !== approved.amount.toString()) return `it moves ${signed.value}, not the approved ${approved.amount}`;
    if (!DECIMAL.test(signed.validAfter) || !DECIMAL.test(signed.validBefore)) return 'its validity is not a number of seconds';
    if (BigInt(signed.validBefore) > wallClock() + BigInt(maxValiditySeconds + SLACK_SECONDS)) {
      return `it stays valid until ${signed.validBefore}, beyond ${maxValiditySeconds} s`;
    }
    if (!BYTES32.test(signed.nonce)) return 'it has no 32-byte nonce';
    if (holds.some((hold) => hold.nonce === signed.nonce)) return 'its nonce is already held';
    return undefined;
  };

  const guard: PocketPaymentGuard = {
    pocket,
    held,
    pending: () => holds.map(({ nonce, amount, payTo, validBefore }) => ({ nonce, amount, payTo, validBefore })),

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
      const amount = BigInt(r.amount);
      const deadline = Date.now() + waitForRefillMs;
      for (;;) {
        // A check only: what is held is the signed payment, in afterPaymentCreation, so nothing stays held for a
        // payment a later hook refuses.
        const verdict = await exclusive(() => check(amount));
        if (verdict.ok) {
          approvals.set(r, { amount, payTo: getAddress(r.payTo) });
          return;
        }
        if (verdict.final || Date.now() >= deadline) return { abort: true, reason: verdict.reason };
        await new Promise((resolve) => setTimeout(resolve, Math.min(pollMs, Math.max(0, deadline - Date.now()))));
      }
    },

    afterPaymentCreation: async ({ paymentRequired, selectedRequirements, paymentPayload }) => {
      const problem = signedProblem(selectedRequirements, paymentPayload);
      if (problem) throw new Error(`the pocket guard stopped a signed payment: ${problem}`);
      const signed = authorizationOf(paymentPayload) as NonNullable<ReturnType<typeof authorizationOf>>;
      const amount = BigInt(signed.value);
      await exclusive(async () => {
        const verdict = await check(amount);
        if (!verdict.ok) throw new Error(`the pocket guard stopped a signed payment: ${verdict.reason}`);
        holds.push({
          nonce: signed.nonce as Hex,
          amount,
          payTo: getAddress(signed.to),
          validBefore: BigInt(signed.validBefore),
          origin: paymentRequired,
        });
      });
    },

    afterPayment: async ({ paymentPayload, requirements: r, settleResponse, paymentRequired, error }) => {
      let signed: ReturnType<typeof authorizationOf> = undefined;
      try {
        const auth = authorizationOf(paymentPayload);
        signed = auth;
        // A payment of the agent's that went out without the guard's check still counts until it settles or expires.
        if (
          auth &&
          sameAddress(auth.from, pocket.agent) &&
          BYTES32.test(auth.nonce) &&
          DECIMAL.test(auth.value) &&
          DECIMAL.test(auth.validBefore) &&
          BigInt(auth.validBefore) > wallClock() &&
          !holds.some((hold) => hold.nonce === auth.nonce)
        ) {
          holds.push({ nonce: auth.nonce as Hex, amount: BigInt(auth.value), payTo: addressOr(auth.to), validBefore: BigInt(auth.validBefore) });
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
      const client = x402
        .registerPolicy(guard.policy)
        .onBeforePaymentCreation(guard.beforePayment)
        .onAfterPaymentCreation(guard.afterPaymentCreation)
        .onPaymentResponse(guard.afterPayment);
      const guardable: GuardableClient<C> = client;
      const create = guardable.createPaymentPayload.bind(client);
      // Every payload the client hands out must be one afterPaymentCreation checked and holds, in this very call:
      // not one a failure hook recovered, nor one a later hook replaced.
      guardable.createPaymentPayload = async (paymentRequired: never): Promise<PaymentPayloadLike> => {
        const call = { ...(paymentRequired as object) }; // one object per call, which the hooks see as paymentRequired
        const release = () => {
          for (const hold of holds.filter((h) => h.origin === call)) drop(hold);
        };
        let payload: PaymentPayloadLike;
        try {
          payload = await create(call as never);
        } catch (err) {
          release();
          throw err;
        }
        const signed = authorizationOf(payload);
        const hold = signed && holds.find((h) => h.nonce === signed.nonce);
        if (
          !signed ||
          !hold ||
          hold.origin !== call ||
          !sameAddress(signed.from, pocket.agent) ||
          !sameAddress(signed.to, hold.payTo) ||
          signed.value !== hold.amount.toString() ||
          signed.validBefore !== hold.validBefore.toString()
        ) {
          release();
          throw new Error('the pocket guard stopped a payment it did not check');
        }
        return payload;
      };
      return client;
    },
  };
  return guard;
}
