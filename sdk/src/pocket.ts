// Helpers for an agent that pays from its pocket: read the pocket on chain, and guard an x402 client so that it
// never signs a payment the pocket cannot make (wrong chain or token, frozen, short) or should not make (above a
// per-payment limit, to a payee outside an allowlist). Payments still go through the stock x402 client; the guard
// plugs into its policy and hooks. The x402 types are described here by the fields used, so the SDK does not depend
// on the x402 packages.
import {
  type Address,
  type BlockTag,
  type Hex,
  encodeFunctionData,
  erc20Abi,
  getAddress,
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
  const block = await client.getBlock({ blockTag: 'latest' });
  const blockNumber = block.number ?? undefined;
  const read = (functionName: string, args: readonly unknown[]) =>
    client.readContract({ address: ref.pocketModule, abi: pocketModuleAbi, functionName, args, blockNumber });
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
      ? await client.getBalance({ address: pocket.agent, blockNumber })
      : ((await client.readContract({
          address: pocket.token,
          abi: erc20Abi,
          functionName: 'balanceOf',
          args: [pocket.agent],
          blockNumber,
        })) as bigint);
  return {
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
}

/** A transaction that freezes the pocket: the agent may send it itself (self-quarantine), as may a guardian. */
export function freezePocketCall(ref: PocketRef): { to: Address; data: Hex } {
  return {
    to: ref.pocketModule,
    data: encodeFunctionData({ abi: pocketModuleAbi, functionName: 'freezePocket', args: [ref.safe, ref.id] }),
  };
}

/** The fields of an x402 payment requirement the guard reads: x402 v2's PaymentRequirements (v1 says `maxAmountRequired`). */
export interface PaymentRequirementsLike {
  scheme: string;
  network: string;
  asset: string;
  payTo: string;
  amount?: string;
  maxAmountRequired?: string;
}

/** What the guard reports for each payment that went out. */
export interface PaymentRecord {
  /** The facilitator settled it. */
  settled: boolean;
  amount: bigint;
  payTo: Address;
  asset: Address;
  network: string;
  transaction?: Hex;
  /** Why it was not settled. */
  reason?: string;
}

export interface PocketGuardOptions {
  client: PocketReader;
  pocket: PocketRef;
  /** The CAIP-2 network of the pocket's chain, such as `eip155:8453`. */
  network: string;
  /** The largest payment, in the token's smallest units. */
  maxPerPayment?: bigint;
  /** Pay these addresses only. */
  payees?: readonly Address[];
  /**
   * When the pocket holds less than a payment, wait this long for a refill (the keeper tops pockets up as windows
   * reset) before refusing. Default 0: refuse at once.
   */
  waitForRefillMs?: number;
  /** How often to look while waiting. Default 1 s. */
  pollMs?: number;
  /** Called for every payment that went out, settled or not. */
  onPayment?: (payment: PaymentRecord) => void;
}

type Abort = { abort: true; reason: string };

export interface PocketPaymentGuard {
  /** The pocket as read when the guard was made. */
  readonly pocket: PocketState;
  /** An x402 PaymentPolicy: keeps the requirements this pocket may pay (its network and token, within the limits). */
  policy<R extends PaymentRequirementsLike>(x402Version: number, requirements: R[]): R[];
  /** An x402 onBeforePaymentCreation hook: refuses, before anything is signed, what the pocket cannot pay now. */
  beforePayment(context: { selectedRequirements: PaymentRequirementsLike }): Promise<void | Abort>;
  /** An x402 onPaymentResponse hook: reports each payment to `onPayment`. */
  afterPayment(context: {
    requirements: PaymentRequirementsLike;
    settleResponse?: { success: boolean; transaction?: string; errorReason?: string; amount?: string };
    error?: Error;
  }): Promise<void>;
  /** Registers the policy and both hooks on an x402Client, which it returns. */
  install<C extends GuardableClient<C>>(client: C): C;
}

/** The x402Client methods `install` uses. */
export interface GuardableClient<C> {
  registerPolicy(policy: PocketPaymentGuard['policy']): C;
  onBeforePaymentCreation(hook: PocketPaymentGuard['beforePayment']): C;
  onPaymentResponse(hook: PocketPaymentGuard['afterPayment']): C;
}

const amountOf = (r: PaymentRequirementsLike): bigint | undefined => {
  const value = r.amount ?? r.maxAmountRequired;
  return value !== undefined && /^\d+$/.test(value) ? BigInt(value) : undefined;
};

const sameAddress = (a: string, b: string) => a.toLowerCase() === b.toLowerCase();

/**
 * Reads the pocket and returns a guard for an x402 client paying from it:
 *
 * ```ts
 * const guard = await createPocketPaymentGuard({ client, pocket, network: 'eip155:8453', maxPerPayment: 50_000n });
 * const fetchWithPayment = wrapFetchWithPayment(fetch, guard.install(new x402Client().register(network, scheme)));
 * ```
 */
export async function createPocketPaymentGuard(options: PocketGuardOptions): Promise<PocketPaymentGuard> {
  const { client, pocket: ref, network, maxPerPayment, payees, waitForRefillMs = 0, pollMs = 1000, onPayment } = options;
  const pocket = await readPocket(client, ref);
  const allowed = (r: PaymentRequirementsLike): string | undefined => {
    const amount = amountOf(r);
    if (r.network !== network) return `the payment is on ${r.network}, the pocket on ${network}`;
    if (!sameAddress(r.asset, pocket.token)) return `the payment is in ${r.asset}, the pocket holds ${pocket.token}`;
    if (amount === undefined) return 'the payment has no amount';
    if (maxPerPayment !== undefined && amount > maxPerPayment) {
      return `the payment of ${amount} is above the limit of ${maxPerPayment}`;
    }
    if (payees !== undefined && !payees.some((payee) => sameAddress(payee, r.payTo))) {
      return `the payee ${r.payTo} is not allowed`;
    }
    return undefined;
  };

  const guard: PocketPaymentGuard = {
    pocket,
    policy: (_version, requirements) => requirements.filter((r) => allowed(r) === undefined),

    async beforePayment({ selectedRequirements: r }) {
      const refused = allowed(r);
      if (refused) return { abort: true, reason: refused };
      const amount = amountOf(r) ?? 0n;
      const deadline = Date.now() + waitForRefillMs;
      for (;;) {
        const now = await readPocket(client, ref);
        if (now.frozen) return { abort: true, reason: 'the pocket is frozen: no payment until the vault owners unfreeze it' };
        if (now.balance >= amount) return;
        if (Date.now() >= deadline) {
          const next =
            now.refillable > 0n
              ? 'a refill is due now'
              : now.windowEndsAt > now.now
                ? `the next window opens in ${now.windowEndsAt - now.now} s`
                : 'the window is open, but the vault cannot refill it';
          return { abort: true, reason: `the pocket holds ${now.balance}, the payment needs ${amount}; ${next}` };
        }
        await new Promise((resolve) => setTimeout(resolve, Math.min(pollMs, Math.max(0, deadline - Date.now()))));
      }
    },

    async afterPayment({ requirements: r, settleResponse, error }) {
      if (!onPayment) return;
      const settled = settleResponse?.success === true;
      onPayment({
        settled,
        amount: settleResponse?.amount !== undefined ? BigInt(settleResponse.amount) : (amountOf(r) ?? 0n),
        payTo: getAddress(r.payTo),
        asset: getAddress(r.asset),
        network: r.network,
        transaction: settleResponse?.transaction ? (settleResponse.transaction as Hex) : undefined,
        reason: settled ? undefined : (settleResponse?.errorReason ?? error?.message ?? 'not settled'),
      });
    },

    install(client) {
      return client.registerPolicy(guard.policy).onBeforePaymentCreation(guard.beforePayment).onPaymentResponse(guard.afterPayment);
    },
  };
  return guard;
}
