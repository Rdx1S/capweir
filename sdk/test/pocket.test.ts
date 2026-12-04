// The pocket helpers: the x402 guard against a pocket whose state the test controls, then readPocket against the
// real PocketModule on anvil (skipped without anvil or without `forge build` in contracts/).
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import { createServer } from 'node:net';
import { after, before, describe, test } from 'node:test';
import {
  type Address,
  type Hex,
  createPublicClient,
  createTestClient,
  createWalletClient,
  getAddress,
  http,
  parseAbi,
  parseUnits,
  publicActions,
  zeroAddress,
} from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import { foundry } from 'viem/chains';
import {
  type PaymentRecord,
  type PaymentRequirementsLike,
  type PocketReader,
  createPocketPaymentGuard,
  freezePocketCall,
  pocketId,
  readPocket,
} from '../src/index.ts';

const NETWORK = 'eip155:8453';
const TOKEN = '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913' as Address;
const AGENT = '0x00000000000000000000000000000000000a6e47' as Address;
const MERCHANT = getAddress('0x000000000000000000000000000000000000beef');
const POCKET = {
  pocketModule: '0x0000000000000000000000000000000000000f00' as Address,
  safe: '0x0000000000000000000000000000000000005afe' as Address,
  id: pocketId('research-agent'),
};

/** A pocket whose state the test sets; the reader answers the reads readPocket makes. */
function fakePocket(state: { balance: bigint; frozen?: boolean; safeFrozen?: boolean; refillable?: bigint; windowStart?: bigint }) {
  let now = 1_000_000n;
  const reader: PocketReader = {
    async getBlock() {
      return { number: 1n, timestamp: now };
    },
    async readContract({ functionName }) {
      if (functionName === 'getPocket') {
        return {
          agent: AGENT,
          cap: 30_000n,
          token: TOKEN,
          period: 15,
          windowStart: state.windowStart ?? now - 5n,
          toppedUp: 30_000n,
          frozen: state.frozen ?? false,
        };
      }
      if (functionName === 'safeFrozen') return state.safeFrozen ?? false;
      if (functionName === 'refillable') return state.refillable ?? 0n;
      if (functionName === 'balanceOf') return state.balance;
      throw new Error(`unexpected read ${functionName}`);
    },
    async getBalance() {
      return 0n;
    },
  };
  return { reader, state, tick: (seconds: bigint) => (now += seconds) };
}

const requirement = (overrides: Partial<PaymentRequirementsLike> = {}): PaymentRequirementsLike => ({
  scheme: 'exact',
  network: NETWORK,
  asset: TOKEN.toLowerCase(),
  amount: '10000',
  payTo: MERCHANT,
  ...overrides,
});

describe('the pocket payment guard', () => {
  test('keeps only the requirements this pocket may pay', async () => {
    const { reader } = fakePocket({ balance: 30_000n });
    const guard = await createPocketPaymentGuard({
      client: reader,
      pocket: POCKET,
      network: NETWORK,
      maxPerPayment: 20_000n,
      payees: [MERCHANT],
    });
    assert.equal(guard.pocket.token, TOKEN);
    const ok = requirement();
    const kept = guard.policy(2, [
      ok,
      requirement({ network: 'eip155:1' }),
      requirement({ asset: '0x0000000000000000000000000000000000000001' }),
      requirement({ amount: '20001' }),
      requirement({ payTo: '0x0000000000000000000000000000000000000002' }),
      requirement({ amount: undefined, maxAmountRequired: '5000' }), // x402 v1
      requirement({ amount: 'lots' }),
    ]);
    assert.deepEqual(kept, [ok, requirement({ amount: undefined, maxAmountRequired: '5000' })]);
    assert.deepEqual(await guard.beforePayment({ selectedRequirements: requirement({ amount: '20001' }) }), {
      abort: true,
      reason: 'the payment of 20001 is above the limit of 20000',
    });
  });

  test('signs nothing while the pocket is frozen or short, and says when it can pay again', async () => {
    const pocket = fakePocket({ balance: 30_000n });
    const guard = await createPocketPaymentGuard({ client: pocket.reader, pocket: POCKET, network: NETWORK });
    assert.equal(await guard.beforePayment({ selectedRequirements: requirement() }), undefined);

    pocket.state.balance = 4_000n;
    assert.deepEqual(await guard.beforePayment({ selectedRequirements: requirement() }), {
      abort: true,
      reason: 'the pocket holds 4000, the payment needs 10000; the next window opens in 10 s',
    });
    pocket.state.refillable = 26_000n;
    assert.match(String((await guard.beforePayment({ selectedRequirements: requirement() }))?.reason), /a refill is due now$/);

    pocket.state.safeFrozen = true;
    assert.deepEqual(await guard.beforePayment({ selectedRequirements: requirement() }), {
      abort: true,
      reason: 'the pocket is frozen: no payment until the vault owners unfreeze it',
    });
  });

  test('can wait for the keeper to refill the pocket', async () => {
    const pocket = fakePocket({ balance: 0n });
    const guard = await createPocketPaymentGuard({
      client: pocket.reader,
      pocket: POCKET,
      network: NETWORK,
      waitForRefillMs: 2_000,
      pollMs: 20,
    });
    setTimeout(() => {
      pocket.state.balance = 30_000n; // the keeper's refill lands
    }, 100);
    const started = Date.now();
    assert.equal(await guard.beforePayment({ selectedRequirements: requirement() }), undefined);
    assert.ok(Date.now() - started < 1_000);

    pocket.state.balance = 0n;
    const gaveUp = await createPocketPaymentGuard({
      client: pocket.reader,
      pocket: POCKET,
      network: NETWORK,
      waitForRefillMs: 100,
      pollMs: 20,
    });
    assert.ok((await gaveUp.beforePayment({ selectedRequirements: requirement() }))?.abort);
  });

  test('reports each payment and installs itself on an x402 client', async () => {
    const { reader } = fakePocket({ balance: 30_000n });
    const payments: PaymentRecord[] = [];
    const guard = await createPocketPaymentGuard({
      client: reader,
      pocket: POCKET,
      network: NETWORK,
      onPayment: (p) => payments.push(p),
    });
    const tx = `0x${'ab'.repeat(32)}` as Hex;
    await guard.afterPayment({ requirements: requirement(), settleResponse: { success: true, transaction: tx } });
    await guard.afterPayment({
      requirements: requirement({ amount: '7' }),
      settleResponse: { success: false, transaction: '', errorReason: 'invalid_exact_evm_insufficient_balance' },
    });
    assert.deepEqual(payments, [
      { settled: true, amount: 10_000n, payTo: MERCHANT, asset: TOKEN, network: NETWORK, transaction: tx, reason: undefined },
      {
        settled: false,
        amount: 7n,
        payTo: MERCHANT,
        asset: TOKEN,
        network: NETWORK,
        transaction: undefined,
        reason: 'invalid_exact_evm_insufficient_balance',
      },
    ]);

    const registered: string[] = [];
    const client = {
      registerPolicy: (policy: unknown) => (registered.push(policy === guard.policy ? 'policy' : '?'), client),
      onBeforePaymentCreation: (hook: unknown) => (registered.push(hook === guard.beforePayment ? 'before' : '?'), client),
      onPaymentResponse: (hook: unknown) => (registered.push(hook === guard.afterPayment ? 'after' : '?'), client),
    };
    assert.equal(guard.install(client), client);
    assert.deepEqual(registered, ['policy', 'before', 'after']);
  });

  test('refuses a pocket that does not exist', async () => {
    const reader: PocketReader = {
      getBlock: async () => ({ number: 1n, timestamp: 1n }),
      readContract: async ({ functionName }) =>
        functionName === 'getPocket'
          ? { agent: zeroAddress, cap: 0n, token: zeroAddress, period: 0, windowStart: 0n, toppedUp: 0n, frozen: false }
          : functionName === 'safeFrozen'
            ? false
            : 0n,
      getBalance: async () => 0n,
    };
    await assert.rejects(readPocket(reader, POCKET), /has no pocket/);
  });
});

// ---------------------------------------------------------------------------------------------------------------

const ARTIFACTS = new URL('../../contracts/out/', import.meta.url);
const artifact = (name: string) => {
  const json = JSON.parse(readFileSync(new URL(`${name}.sol/${name}.json`, ARTIFACTS), 'utf8'));
  return { abi: json.abi, bytecode: json.bytecode.object as Hex };
};
const anvilMissing = spawnSync('anvil', ['--version']).status !== 0;
const skipChain = anvilMissing
  ? 'anvil is not installed'
  : !existsSync(new URL('PocketModule.sol/PocketModule.json', ARTIFACTS))
    ? 'run forge build in contracts/ first'
    : false;

describe('readPocket against the PocketModule contract', { skip: skipChain }, () => {
  let stop = () => {};
  let rpcUrl = '';

  before(async () => {
    const port = await new Promise<number>((resolve) => {
      const probe = createServer().listen(0, () => {
        const { port } = probe.address() as { port: number };
        probe.close(() => resolve(port));
      });
    });
    const anvil = spawn('anvil', ['--port', String(port), '--silent'], { stdio: 'ignore' });
    stop = () => anvil.kill();
    rpcUrl = `http://127.0.0.1:${port}`;
    const client = createPublicClient({ chain: foundry, transport: http(rpcUrl) });
    for (let i = 0; ; i++) {
      if (await client.getChainId().catch(() => undefined)) break;
      if (i > 100) throw new Error('anvil did not start');
      await new Promise((resolve) => setTimeout(resolve, 100));
    }
  });
  after(() => stop());

  test('reads balances, windows and freezes as the contract sees them', async () => {
    // anvil's first two default accounts: one acts as the vault (PocketModule keys pockets by msg.sender), one as
    // the agent.
    const safe = privateKeyToAccount('0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80');
    const agent = privateKeyToAccount('0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d');
    const wallet = (account: typeof safe) =>
      createWalletClient({ account, chain: foundry, transport: http(rpcUrl) }).extend(publicActions);
    const vault = wallet(safe);
    const test = createTestClient({ mode: 'anvil', chain: foundry, transport: http(rpcUrl) });
    const deploy = async (name: string) => {
      const { abi, bytecode } = artifact(name);
      const hash = await vault.deployContract({ abi, bytecode, args: [] });
      return (await vault.waitForTransactionReceipt({ hash })).contractAddress as Address;
    };
    const [pocketModule, token] = [await deploy('PocketModule'), await deploy('ERC20Mock')];
    const send = async (from: typeof vault, address: Address, abi: string[], functionName: string, args: unknown[]) =>
      from.waitForTransactionReceipt({
        hash: await from.writeContract({ address, abi: parseAbi(abi), functionName, args, chain: foundry, account: from.account }),
      });
    const cap = parseUnits('0.03', 6);
    const id = pocketId('research-agent');
    await send(vault, pocketModule, ['function setPocket(bytes32,address,address,uint96,uint32)'], 'setPocket', [
      id,
      agent.address,
      token,
      cap,
      15,
    ]);
    await send(vault, token, ['function mint(address,uint256)'], 'mint', [agent.address, parseUnits('0.01', 6)]);
    const ref = { pocketModule, safe: safe.address, id };

    let state = await readPocket(vault, ref);
    assert.equal(state.agent, agent.address);
    assert.equal(state.token, getAddress(token));
    assert.equal(state.cap, cap);
    assert.equal(state.period, 15);
    assert.equal(state.balance, parseUnits('0.01', 6));
    assert.equal(state.refillable, parseUnits('0.02', 6), 'up to the cap');
    assert.equal(state.frozen, false);

    // The agent quarantines its own pocket.
    const call = freezePocketCall(ref);
    const agentWallet = wallet(agent);
    await agentWallet.waitForTransactionReceipt({ hash: await agentWallet.sendTransaction({ ...call, chain: foundry }) });
    state = await readPocket(vault, ref);
    assert.equal(state.frozen, true);
    assert.equal(state.refillable, 0n);

    // A guard on this pocket signs nothing now.
    const guard = await createPocketPaymentGuard({ client: vault, pocket: ref, network: 'eip155:31337' });
    const verdict = await guard.beforePayment({
      selectedRequirements: { scheme: 'exact', network: 'eip155:31337', asset: token, amount: '1', payTo: MERCHANT },
    });
    assert.match(String(verdict?.reason), /frozen/);
    await test.mine({ blocks: 1 });
  });
});
