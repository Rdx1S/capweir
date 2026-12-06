// Capweir demo: an AI agent pays for data over x402 from a capped pocket, on Base Sepolia (live) or a fork (local).
import { type Hex, encodeFunctionData, erc20Abi, formatEther } from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import { abis } from './artifacts.ts';
import {
  addressLink,
  chainTime,
  fundOnFork,
  mineOnFork,
  publicClient,
  runCost,
  txLink,
  usdcBalance,
  walletFor,
} from './chain.ts';
import {
  FACILITATOR_URL,
  FAUCET_URL,
  MODE,
  NETWORK,
  POCKET_CAP,
  POCKET_ID,
  POCKET_PERIOD,
  PRICE,
  USDC,
  VAULT_FUNDING,
} from './config.ts';
import type { Keeper } from '../../keeper/src/index.ts';
import { type PocketPaymentGuard, createPocketPaymentGuard } from '../../sdk/src/index.ts';
import { type Deployment, ensureDeployment } from './deploy.ts';
import { type DemoKeys, loadKeys } from './env.ts';
import { startKeeper } from './keeper.ts';
import { bold, dim, fail, info, ok, sleep, step, usd, warn } from './log.ts';
import { execHybrid, freezeWithPQ, isFrozen, refill, windowStart } from './vault.ts';
import { createAgent, createFacilitatorClient, startMarketDataServer } from './x402.ts';

type Agent = ReturnType<typeof createAgent>;

async function main(): Promise<void> {
  const keys = loadKeys();
  const owner = privateKeyToAccount(keys.owner);
  const relayer = privateKeyToAccount(keys.relayer);
  const agent = createAgent(keys.agent);

  console.log(bold('\nCapweir · an AI agent pays over x402 from a capped pocket; the vault root is post-quantum'));
  info(
    `Base Sepolia (${NETWORK}) · ${MODE === 'live' ? 'live' : 'local fork'} · facilitator: ${
      MODE === 'live' ? FACILITATOR_URL : 'in-process'
    }`,
  );
  if (MODE === 'local') {
    await fundOnFork(relayer.address, 10n ** 19n, 10_000_000n);
  } else {
    const [eth, needed] = await Promise.all([publicClient.getBalance({ address: relayer.address }), runCost()]);
    if (eth < needed) {
      throw new Error(
        `relayer ${relayer.address} needs about ${formatEther(needed)} Base Sepolia ETH for gas at current fees ` +
          `(has ${formatEther(eth)}). Test ETH is free: ${FAUCET_URL}`,
      );
    }
  }

  step(1, 'Vault: a Safe that needs a hardware-wallet key AND a post-quantum key');
  const { deployment, fresh } = await ensureDeployment(keys);
  ok(`Safe ${addressLink(deployment.safe)}`);
  info(
    `owners: ECDSA ${owner.address} + PQOwner ${deployment.pqOwner} (SLH-DSA-SHA2-128s, FIPS 205) · threshold 2` +
      (fresh ? '' : ' · reused'),
  );
  await fundVault(deployment, keys);
  if (await isFrozen(deployment)) {
    const unfreeze = encodeFunctionData({ abi: abis.pockets, functionName: 'unfreeze' });
    const r = await execHybrid(deployment, keys, { to: deployment.pocketModule, data: unfreeze });
    warn(`the previous run left the vault frozen: unfrozen with both keys (${r.gasUsed.toLocaleString()} gas)`);
  }

  step(2, `The owner gives the agent a pocket: at most ${usd(POCKET_CAP)} per ${POCKET_PERIOD}s window`);
  const setPocket = encodeFunctionData({
    abi: abis.pockets,
    functionName: 'setPocket',
    args: [POCKET_ID, agent.address, USDC, POCKET_CAP, POCKET_PERIOD],
  });
  const budget = await execHybrid(deployment, keys, { to: deployment.pocketModule, data: setPocket });
  ok(
    `approved by ECDSA + SLH-DSA: a ${budget.pqSignatureBytes.toLocaleString()}-byte post-quantum signature ` +
      `(signed in ${(budget.pqSignMs / 1000).toFixed(1)}s) verified on-chain`,
  );
  info(`${budget.gasUsed.toLocaleString()} gas · ${txLink(budget.hash)}`);
  info(`agent pocket ${addressLink(agent.address)}: no ETH, no key to the vault`);

  step(3, `A paid API: GET /market-data costs ${PRICE} in USDC over x402`);
  const server = await startMarketDataServer(keys.merchant, createFacilitatorClient(keys.relayer));
  const endpoint = `${server.url}/market-data`;
  ok(`${endpoint} → 402 Payment Required unless paid · pays to ${keys.merchant}`);

  const merchantBefore = await usdcBalance(keys.merchant);
  try {
    step(4, 'Window 1: the keeper tops up the pocket; the agent buys data until the budget runs out');
    const keeper = await startKeeper(deployment, keys);
    await keeperTick(keeper, 'no refill due');
    await shop(agent, endpoint, 4);
    await keeperTick(keeper, "nothing due: this window's budget is used up");
    const guard = await pocketGuard(deployment, keys.agent);
    const guarded = createAgent(keys.agent, guard);
    await refusedBeforeSigning(guarded, endpoint);

    step(5, `Window 2: the budget resets after ${POCKET_PERIOD}s`);
    await waitForNextWindow(deployment);
    await keeperTick(keeper, 'no refill due');
    info('this time the agent pays through the pocket guard: checked, signed, held until the chain shows it settled');
    await shop(guarded, endpoint, 1);

    step(6, 'Something looks wrong: the owner pulls the brake with the post-quantum key alone');
    const freeze = await freezeWithPQ(deployment, keys, keeper);
    ok('the keeper relayed freezeBySig after simulating it; the SLH-DSA signature is verified on-chain');
    info(`${freeze.gasUsed.toLocaleString()} gas · ${txLink(freeze.hash)}`);
    await keeperTick(keeper, 'no refill while the vault is frozen');
    await directRefill(deployment, keys);
    info(`the agent can still spend what is already in its pocket (${usd(await usdcBalance(agent.address))}), no more:`);
    await shop(agent, endpoint, 3);
    await refusedBeforeSigning(guarded, endpoint);
    info(`the guard holds ${usd(guard.held())} for signed payments: the one it signed in window 2 cleared once the chain showed it settled`);
  } finally {
    await server.close();
  }

  step(7, 'Result');
  const paid = (await usdcBalance(keys.merchant)) - merchantBefore;
  ok(`the agent paid ${usd(paid)} for data with a stock x402 client`);
  ok(`the vault's exposure was capped at ${usd(POCKET_CAP)} per window; it stays frozen until both keys agree`);
  ok("every grant of authority needed the post-quantum key: an ECDSA key alone, even one derived by a quantum computer, can't touch the vault");
  info(`vault balance: ${usd(await usdcBalance(deployment.safe))} USDC`);
}

async function fundVault(deployment: Deployment, keys: DemoKeys): Promise<void> {
  const balance = await usdcBalance(deployment.safe);
  if (balance < VAULT_FUNDING) {
    const amount = VAULT_FUNDING - balance;
    const relayer = walletFor(keys.relayer);
    const available = await usdcBalance(relayer.account.address);
    if (available < amount) {
      throw new Error(
        `relayer ${relayer.account.address} needs ${usd(amount)} test USDC to fund the vault ` +
          `(has ${usd(available)}). Test USDC is free: ${FAUCET_URL} or https://faucet.circle.com (Base Sepolia)`,
      );
    }
    const hash = await relayer.writeContract({
      address: USDC,
      abi: erc20Abi,
      functionName: 'transfer',
      args: [deployment.safe, amount],
      chain: relayer.chain,
      account: relayer.account,
    });
    await publicClient.waitForTransactionReceipt({ hash });
    ok(`vault funded with ${usd(amount)} USDC · ${txLink(hash)}`);
  }
  info(`vault balance: ${usd(await usdcBalance(deployment.safe))} USDC`);
}

/** One pass of the keeper: its alerts print as they come, its refills here. */
async function keeperTick(keeper: Keeper, idle: string): Promise<void> {
  if (MODE === 'local') await mineOnFork();
  const report = await keeper.tick();
  for (const refilled of report.refills) ok(`keeper refill: +${usd(refilled.amount)} to the pocket · ${txLink(refilled.tx)}`);
  if (report.refills.length === 0) info(`keeper: ${idle}`);
}

/** Anyone may call refill; once the vault is frozen, the chain itself refuses it. */
async function directRefill(deployment: Deployment, keys: DemoKeys): Promise<void> {
  const result = await refill(deployment, keys);
  if (result.status === 'reverted') fail(`a direct refill by any account reverts on-chain with ${result.reason}`);
  else warn(`a direct refill went through: +${usd(result.amount)}`);
}

/** The SDK's pocket guard for the agent's pocket: a budget-aware agent signs its x402 payments through it. */
function pocketGuard(deployment: Deployment, agentKey: Hex): Promise<PocketPaymentGuard> {
  return createPocketPaymentGuard({
    client: publicClient,
    pocket: { pocketModule: deployment.pocketModule, safe: deployment.safe, id: POCKET_ID },
    network: NETWORK,
    signer: privateKeyToAccount(agentKey),
  });
}

/** A budget-aware agent asks its pocket first, and signs nothing it cannot pay. */
async function refusedBeforeSigning(agent: Agent, endpoint: string): Promise<void> {
  const purchase = await agent.buy(endpoint);
  if (purchase.ok) warn(`the guarded agent paid: ${purchase.data.pair} ${purchase.data.price.toFixed(2)}`);
  else info(`with the SDK's pocket guard on the same client, nothing is signed: ${purchase.reason}`);
}

async function shop(agent: Agent, endpoint: string, attempts: number): Promise<void> {
  for (let i = 0; i < attempts; i++) {
    const purchase = await agent.buy(endpoint);
    if (!purchase.ok) {
      fail(`payment refused: ${purchase.reason}`);
      return;
    }
    const settlement = purchase.transaction ? ` · ${txLink(purchase.transaction as Hex)}` : '';
    ok(`agent bought ${purchase.data.pair} ${purchase.data.price.toFixed(2)} for ${PRICE}${settlement}`);
  }
}

async function waitForNextWindow(deployment: Deployment): Promise<void> {
  const target = (await windowStart(deployment)) + POCKET_PERIOD;
  const tty = process.stdout.isTTY;
  let announced = false;
  for (;;) {
    if (MODE === 'local') await mineOnFork();
    const now = await chainTime();
    if (now >= target) break;
    if (tty) process.stdout.write(`\r    ${dim(`· next window in ${target - now}s `)}`);
    else if (!announced) info(`waiting ${target - now}s for the next window`);
    announced = true;
    await sleep(Math.min(2000, (target - now) * 1000));
  }
  if (tty && announced) process.stdout.write(`\r${' '.repeat(40)}\r`);
}

main().catch((err: unknown) => {
  console.error(`\n${err instanceof Error ? (err.stack ?? err.message) : String(err)}`);
  process.exit(1);
});
