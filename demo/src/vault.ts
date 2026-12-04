import { type Address, type Hex, BaseError, ContractFunctionRevertedError, size, zeroAddress } from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import { generatePQKeyPair, packSafeSignatures, signForPQOwner } from '../../sdk/src/index.ts';
import { abis } from './artifacts.ts';
import { publicClient, walletFor } from './chain.ts';
import { POCKET_ID } from './config.ts';
import type { Deployment } from './deploy.ts';
import type { DemoKeys } from './env.ts';

export interface Receipt {
  hash: Hex;
  gasUsed: bigint;
}

export interface HybridReceipt extends Receipt {
  pqSignatureBytes: number;
  pqSignMs: number;
}

function pqSecretKey(keys: DemoKeys): Hex {
  return generatePQKeyPair(keys.pqSeed).secretKey;
}

/** Executes a Safe transaction approved by both owners: the ECDSA key AND the SLH-DSA key (via PQOwner). */
export async function execHybrid(
  deployment: Deployment,
  keys: DemoKeys,
  call: { to: Address; data: Hex; value?: bigint },
): Promise<HybridReceipt> {
  const { safe, pqOwner } = deployment;
  const value = call.value ?? 0n;
  const nonce = await publicClient.readContract({ address: safe, abi: abis.safe, functionName: 'nonce' });
  const safeTxHash = (await publicClient.readContract({
    address: safe,
    abi: abis.safe,
    functionName: 'getTransactionHash',
    args: [call.to, value, call.data, 0, 0n, 0n, 0n, zeroAddress, zeroAddress, nonce],
  })) as Hex;

  const owner = privateKeyToAccount(keys.owner);
  const ecdsa = await owner.sign({ hash: safeTxHash });
  const started = performance.now();
  const pq = signForPQOwner(pqSecretKey(keys), { chainId: publicClient.chain.id, pqOwner, hash: safeTxHash });
  const pqSignMs = performance.now() - started;
  const signatures = packSafeSignatures([
    { signer: owner.address, kind: 'ecdsa', data: ecdsa },
    { signer: pqOwner, kind: 'contract', data: pq },
  ]);

  const relayer = walletFor(keys.relayer);
  const hash = await relayer.writeContract({
    address: safe,
    abi: abis.safe,
    functionName: 'execTransaction',
    args: [call.to, value, call.data, 0, 0n, 0n, 0n, zeroAddress, zeroAddress, signatures],
    chain: relayer.chain,
    account: relayer.account,
  });
  const receipt = await publicClient.waitForTransactionReceipt({ hash });
  if (receipt.status !== 'success') throw new Error(`Safe transaction reverted: ${hash}`);
  return { hash, gasUsed: receipt.gasUsed, pqSignatureBytes: size(pq), pqSignMs };
}

/** Freezes every pocket of the vault with the post-quantum key alone; any account can relay the signature. */
export async function freezeWithPQ(deployment: Deployment, keys: DemoKeys): Promise<HybridReceipt> {
  const deadline = BigInt(Math.floor(Date.now() / 1000) + 3600);
  const digest = (await publicClient.readContract({
    address: deployment.pocketModule,
    abi: abis.pockets,
    functionName: 'freezeDigest',
    args: [deployment.safe, deadline],
  })) as Hex;
  const started = performance.now();
  const pq = signForPQOwner(pqSecretKey(keys), {
    chainId: publicClient.chain.id,
    pqOwner: deployment.pqOwner,
    hash: digest,
  });
  const pqSignMs = performance.now() - started;
  const relayer = walletFor(keys.relayer);
  const hash = await relayer.writeContract({
    address: deployment.pocketModule,
    abi: abis.pockets,
    functionName: 'freezeBySig',
    args: [deployment.safe, deployment.pqOwner, deadline, pq],
    chain: relayer.chain,
    account: relayer.account,
  });
  const receipt = await publicClient.waitForTransactionReceipt({ hash });
  if (receipt.status !== 'success') throw new Error(`freezeBySig reverted: ${hash}`);
  return { hash, gasUsed: receipt.gasUsed, pqSignatureBytes: size(pq), pqSignMs };
}

export async function refillable(deployment: Deployment): Promise<bigint> {
  return (await publicClient.readContract({
    address: deployment.pocketModule,
    abi: abis.pockets,
    functionName: 'refillable',
    args: [deployment.safe, POCKET_ID],
  })) as bigint;
}

export async function isFrozen(deployment: Deployment): Promise<boolean> {
  return (await publicClient.readContract({
    address: deployment.pocketModule,
    abi: abis.pockets,
    functionName: 'safeFrozen',
    args: [deployment.safe],
  })) as boolean;
}

export async function windowStart(deployment: Deployment): Promise<number> {
  const pocket = (await publicClient.readContract({
    address: deployment.pocketModule,
    abi: abis.pockets,
    functionName: 'getPocket',
    args: [deployment.safe, POCKET_ID],
  })) as { windowStart: bigint };
  return Number(pocket.windowStart);
}

export type RefillResult = { status: 'refilled'; amount: bigint; receipt: Receipt } | { status: 'reverted'; reason: string };

/** Anyone may trigger a refill; the keeper here is the relayer. Simulates first so reverts come back decoded. */
export async function refill(deployment: Deployment, keys: DemoKeys): Promise<RefillResult> {
  const relayer = walletFor(keys.relayer);
  try {
    const { request, result } = await publicClient.simulateContract({
      account: relayer.account,
      address: deployment.pocketModule,
      abi: abis.pockets,
      functionName: 'refill',
      args: [deployment.safe, POCKET_ID],
    });
    const amount = result as bigint;
    if (amount === 0n) return { status: 'refilled', amount, receipt: { hash: '0x', gasUsed: 0n } };
    const hash = await relayer.writeContract(request);
    const receipt = await publicClient.waitForTransactionReceipt({ hash });
    return { status: 'refilled', amount, receipt: { hash, gasUsed: receipt.gasUsed } };
  } catch (err) {
    if (err instanceof BaseError) {
      const revert = err.walk((e) => e instanceof ContractFunctionRevertedError);
      if (revert instanceof ContractFunctionRevertedError) {
        return { status: 'reverted', reason: `${revert.data?.errorName ?? revert.reason ?? 'reverted'}()` };
      }
    }
    throw err;
  }
}
