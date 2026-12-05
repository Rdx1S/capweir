// Helpers for an agent that pays from its pocket: read the pocket on chain, and guard an x402 client so that it
// signs no payment the pocket cannot make (wrong chain or token, frozen, short) or should not make (above a
// per-payment limit, to a payee outside an allowlist, valid for too long). Payments still go through the stock x402
// client; the guard plugs into its policy and hooks. The x402 types are described here by the fields used, so the SDK
// does not depend on the x402 packages.
//
// The guard expects merchants to be hostile. It approves only x402 v2 `exact` payments made by EIP-3009 transfer
// authorization (USDC's transferWithAuthorization) in the pocket's token, and:
// - holds back every payment it approved until the chain shows the authorization used or the authorization expires,
//   so a merchant that keeps a signed payment, or says it failed, cannot make the guard sign beyond the balance;
// - caps how long a signed payment stays valid (`maxValiditySeconds`), since the merchant picks it;
// - checks the signed authorization (signer, payee, amount, validity) before the client sends it, so a hook or scheme
//   that changes the payment after the guard approved it stops the payment;
// - never throws from the response hook, which runs after the payment went through.
// The pocket's on-chain cap bounds what any agent key can lose, guard or not.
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

/** Reads a pocket at the latest block. Throws if it does not exist. */
export async function readPocket(client: PocketReader, ref: PocketRef): Promise<PocketState> {
  return (await snapshot(client, ref)).state;
}

/**
 * The pocket, and whether each EIP-3009 nonce of its agent is used, all at one block. Reads pinned to a block can
 * fail on load-balanced RPC endpoints that have not seen it yet, so a failed snapshot is tried once more.
 */
async function snapshot(
  client: PocketReader,
  ref: PocketRef,
  nonces: { token: Address; agent: Address; nonce: Hex }[] = [],
): Promise<{ state: PocketState; used: boolean[] }> {
  for (let attempt = 0; ; attempt++) {
    try {
      return await snapshotOnce(client, ref, nonces);
    } catch (err) {
      if (attempt > 0 || (err instanceof Error && /has no pocket/.test(err.message))) throw err;
    }
  }
}

async function snapshotOnce(
  client: PocketReader,
  ref: PocketRef,
  nonces: { token: Address; agent: Address; nonce: Hex }[],
): Promise<{ state: PocketState; used: boolean[] }> {
  const block = await client.getBlock({ blockTag: 'latest' });
  const blockNumber = block.number ?? undefined;
  const read = (functionName: string, args: readonly unknown[]) =>
    client.readContract({ address: ref.pocketModule, abi: pocketModuleAbi, functionName, args, blockNumber });
  const [pocket, safeFrozen, refillable, used] = (await Promise.all([
    read('getPocket', [ref.safe, ref.id]),
    read('safeFrozen', [ref.safe]),
    read('refillable', [ref.safe, ref.id]),
    Promise.all(
      nonces.map(({ token, agent, nonce }) =>
        client.readContract({ address: token, abi: eip3009Abi, functionName: 'authorizationState', args: [agent, nonce], blockNumber }),
      ),
    ),
  ])) as [
    { agent: Address; cap: bigint; token: Address; period: number; windowStart: bigint; frozen: boolean },
    boolean,
    bigint,
    boolean[],
  ];
  if (pocket.agent === zeroAddress) throw new Error(`the vault ${ref.safe} has no pocket ${ref.id}`);
  const balance =
    pocket.token === zeroAddress
      ? await client.getBalance({ address: pocket.agent, blockNumber })
      : ((await client.readContract({
          address: pocket.token,
          abi: erc20Abi,
          functionName: 'balanceOf',
          args: [pocket.agent],
          blockNumber,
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
  return { state, used };
}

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
  /** What the guard holds back now for payments it approved that have not settled or expired. */
  readonly held: () => bigint;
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
  /** An x402 onAfterPaymentCreation hook: stops a signed payment that is not the one approved. */
  readonly afterPaymentCreation: (context: {
    selectedRequirements: PaymentRequirementsLike;
    paymentPayload: PaymentPayloadLike;
  }) => Promise<void>;
  /** An x402 onPaymentCreationFailure hook: releases what was held for a payment that was never signed. */
  readonly afterPaymentFailure: (context: { selectedRequirements: PaymentRequirementsLike }) => Promise<void>;
  /** An x402 onPaymentResponse hook: reports each payment to `onPayment`. Never throws. */
  readonly afterPayment: (context: {
    paymentPayload: PaymentPayloadLike;
    requirements: PaymentRequirementsLike;
    settleResponse?: { success: boolean; transaction?: string; errorReason?: string };
    paymentRequired?: unknown;
    error?: Error;
  }) => Promise<void>;
  /** Registers the policy and the hooks on an x402Client, which it returns. */
  install<C extends GuardableClient<C>>(client: C): C;
}

/** The x402Client methods `install` uses (properties, so that their hook types are checked strictly). */
export interface GuardableClient<C> {
  registerPolicy: (policy: PocketPaymentGuard['policy']) => C;
  onBeforePaymentCreation: (hook: PocketPaymentGuard['beforePayment']) => C;
  onAfterPaymentCreation: (hook: PocketPaymentGuard['afterPaymentCreation']) => C;
  onPaymentCreationFailure: (hook: PocketPaymentGuard['afterPaymentFailure']) => C;
  onPaymentResponse: (hook: PocketPaymentGuard['afterPayment']) => C;
}

/** A payment the guard approved, held against the balance until it settles or can no longer settle. */
interface Hold {
  amount: bigint;
  payTo: Address;
  /** The requirements object approved, which the client's later hooks receive. */
  requirements: object;
  /** Until when (ms) a hold whose authorization was never reported signed stands. */
  until: number;
  /** Set once the authorization is signed and checked. */
  nonce?: Hex;
  /** EIP-3009 validBefore (chain seconds). */
  validBefore?: bigint;
}

const DECIMAL = /^\d+$/;
const BYTES32 = /^0x[0-9a-fA-F]{64}$/;
/** Clock skew allowed between the scheme's validBefore and the guard's limit, in seconds. */
const SLACK_SECONDS = 60;
const MIN_POLL_MS = 50;

const sameAddress = (a: string, b: string) => a.toLowerCase() === b.toLowerCase();
const message = (err: unknown) => (err instanceof Error ? err.message : String(err));
const addressOr = (value: unknown): Address =>
  (typeof value === 'string' && isAddress(value, { strict: false }) ? getAddress(value) : String(value)) as Address;

/** The EIP-3009 authorization in a payload of the exact EVM scheme, if it is one. */
function authorizationOf(payload: PaymentPayloadLike | undefined) {
  const authorization = (payload?.payload as { authorization?: unknown } | undefined)?.authorization;
  if (typeof authorization !== 'object' || authorization === null) return undefined;
  const { from, to, value, validAfter, validBefore, nonce } = authorization as Record<string, unknown>;
  const strings = [from, to, value, validAfter, validBefore, nonce].every((field) => typeof field === 'string');
  return strings
    ? { from, to, value, validAfter, validBefore, nonce } as Record<'from' | 'to' | 'value' | 'validAfter' | 'validBefore' | 'nonce', string>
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
  const waitForRefillMs = options.waitForRefillMs ?? 0;
  const pollMs = Math.max(options.pollMs ?? 1000, MIN_POLL_MS);
  if (!Number.isSafeInteger(maxValiditySeconds) || maxValiditySeconds <= 0) {
    throw new RangeError('maxValiditySeconds must be a positive whole number of seconds');
  }
  const chainId = await client.getChainId();
  if (network !== `eip155:${chainId}`) {
    throw new Error(`the client reads chain ${chainId}, but the guard is for ${network}`);
  }
  const pocket = await readPocket(client, ref);
  if (pocket.token === zeroAddress) throw new Error('the pocket holds the native coin, which x402 exact payments cannot move');

  const holds: Hold[] = [];
  const drop = (hold: Hold | undefined) => {
    const at = hold ? holds.indexOf(hold) : -1;
    if (at >= 0) holds.splice(at, 1);
  };
  const held = () => holds.reduce((sum, hold) => sum + hold.amount, 0n);

  // Checks and holds run one at a time, so two payments at once cannot both count the same balance.
  let tail: Promise<unknown> = Promise.resolve();
  const exclusive = <T>(task: () => Promise<T>): Promise<T> => {
    const run = tail.then(task);
    tail = run.catch(() => undefined);
    return run;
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
    if (typeof r.amount !== 'string' || !DECIMAL.test(r.amount)) return 'the payment has no amount';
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

  type Verdict = { approved: true } | { approved: false; reason: string; final: boolean };

  /** One look at the chain: clears settled and expired holds, then holds `amount` if the pocket can pay it. */
  const tryHold = async (r: PaymentRequirementsLike, amount: bigint, payTo: Address): Promise<Verdict> => {
    const signed = holds.filter((hold) => hold.nonce !== undefined);
    const { state, used } = await snapshot(
      client,
      ref,
      signed.map((hold) => ({ token: pocket.token, agent: pocket.agent, nonce: hold.nonce as Hex })),
    );
    signed.forEach((hold, i) => {
      if (used[i] || BigInt(state.now) >= (hold.validBefore as bigint)) drop(hold);
    });
    for (const hold of holds.filter((h) => h.nonce === undefined && Date.now() > h.until)) drop(hold);

    if (state.agent !== pocket.agent || state.token !== pocket.token) {
      return { approved: false, final: true, reason: 'the pocket changed its agent or token since the guard was made: make a new guard' };
    }
    if (state.frozen) {
      return { approved: false, final: true, reason: 'the pocket is frozen: no payment until the vault owners unfreeze it' };
    }
    const reserved = held();
    if (state.balance - reserved >= amount) {
      holds.push({ amount, payTo, requirements: r, until: Date.now() + (maxValiditySeconds + SLACK_SECONDS) * 1000 });
      return { approved: true };
    }
    const holding = `the pocket holds ${state.balance}${reserved > 0n ? ` with ${reserved} held back for signed payments not yet settled` : ''}`;
    if (amount > state.cap) {
      return {
        approved: false,
        final: true,
        reason: `${holding}, and the payment of ${amount} is above its cap of ${state.cap}, which no refill exceeds`,
      };
    }
    const next =
      state.refillable > 0n
        ? `a refill of ${state.refillable} is due now`
        : state.windowEndsAt > state.now
          ? `the next window opens in ${state.windowEndsAt - state.now} s`
          : 'the held payments clear once they settle or expire';
    return { approved: false, final: false, reason: `${holding}, the payment needs ${amount}; ${next}` };
  };

  const guard: PocketPaymentGuard = {
    pocket,
    held,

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
      const payTo = getAddress(r.payTo);
      const deadline = Date.now() + waitForRefillMs;
      for (;;) {
        let verdict: Verdict;
        try {
          verdict = await exclusive(() => tryHold(r, amount, payTo));
        } catch (err) {
          verdict = { approved: false, final: false, reason: `the pocket could not be read: ${message(err)}` };
        }
        if (verdict.approved) return;
        if (verdict.final || Date.now() >= deadline) return { abort: true, reason: verdict.reason };
        await new Promise((resolve) => setTimeout(resolve, Math.min(pollMs, Math.max(0, deadline - Date.now()))));
      }
    },

    afterPaymentCreation: async ({ selectedRequirements, paymentPayload }) => {
      const signed = authorizationOf(paymentPayload);
      const hold =
        holds.find((h) => h.nonce === undefined && h.requirements === selectedRequirements) ??
        holds.find(
          (h) => h.nonce === undefined && signed !== undefined && sameAddress(signed.to, h.payTo) && signed.value === h.amount.toString(),
        );
      const accepted = paymentPayload?.accepted;
      const latest = BigInt(Math.floor(Date.now() / 1000) + maxValiditySeconds + SLACK_SECONDS);
      const problem = !hold
        ? 'this guard approved no such payment'
        : paymentPayload?.x402Version !== 2 || accepted?.scheme !== 'exact' || accepted.network !== network
          ? 'it is not an x402 v2 exact payment on the pocket’s network'
          : (accepted.extra?.assetTransferMethod ?? 'eip3009') !== 'eip3009' || !signed
            ? 'it is not an EIP-3009 transfer authorization'
            : !sameAddress(String(accepted.asset), pocket.token)
              ? `it moves ${accepted.asset}, not the pocket’s token`
              : !sameAddress(signed.from, pocket.agent)
                ? `it is signed for ${signed.from}, not the pocket’s agent`
                : !sameAddress(signed.to, hold.payTo)
                  ? `it pays ${signed.to}, not the approved ${hold.payTo}`
                  : signed.value !== hold.amount.toString()
                    ? `it moves ${signed.value}, not the approved ${hold.amount}`
                    : !DECIMAL.test(signed.validAfter) || !DECIMAL.test(signed.validBefore) || BigInt(signed.validBefore) > latest
                      ? `it stays valid until ${signed.validBefore}, beyond ${maxValiditySeconds} s`
                      : !BYTES32.test(signed.nonce)
                        ? 'it has no 32-byte nonce'
                        : undefined;
      if (problem || !hold || !signed) {
        drop(hold);
        throw new Error(`the pocket guard stopped a signed payment: ${problem}`);
      }
      hold.nonce = signed.nonce as Hex;
      hold.validBefore = BigInt(signed.validBefore);
    },

    afterPaymentFailure: async ({ selectedRequirements }) => {
      drop(holds.find((h) => h.nonce === undefined && h.requirements === selectedRequirements));
    },

    afterPayment: async ({ paymentPayload, requirements: r, settleResponse, paymentRequired, error }) => {
      if (!onPayment) return;
      let record: PaymentRecord;
      try {
        const signed = authorizationOf(paymentPayload);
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
        const result = onPayment(record);
        if (result instanceof Promise) result.catch(() => {});
      } catch {
        // The payment went through; a failing report must not lose the response.
      }
    },

    install(x402) {
      return x402
        .registerPolicy(guard.policy)
        .onBeforePaymentCreation(guard.beforePayment)
        .onAfterPaymentCreation(guard.afterPaymentCreation)
        .onPaymentCreationFailure(guard.afterPaymentFailure)
        .onPaymentResponse(guard.afterPayment);
    },
  };
  return guard;
}
