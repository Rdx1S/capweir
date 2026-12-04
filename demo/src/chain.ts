import {
  type Address,
  type Hex,
  createPublicClient,
  createWalletClient,
  encodeAbiParameters,
  erc20Abi,
  http,
  keccak256,
  numberToHex,
  pad,
} from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import { EXPLORER, MODE, RPC_URL, USDC, USDC_BALANCES_SLOT, chain } from './config.ts';

export const publicClient = createPublicClient({ chain, transport: http(RPC_URL) });

export function walletFor(privateKey: Hex) {
  return createWalletClient({ account: privateKeyToAccount(privateKey), chain, transport: http(RPC_URL) });
}

export function txLink(hash: Hex): string {
  return MODE === 'live' ? `${EXPLORER}/tx/${hash}` : `${hash} (local fork)`;
}

export function addressLink(address: Address): string {
  return MODE === 'live' ? `${EXPLORER}/address/${address}` : address;
}

export async function usdcBalance(account: Address): Promise<bigint> {
  return publicClient.readContract({ address: USDC, abi: erc20Abi, functionName: 'balanceOf', args: [account] });
}

export async function chainTime(): Promise<number> {
  return Number((await publicClient.getBlock()).timestamp);
}

// ----- local fork helpers (anvil) ---------------------------------------------------------------------------

async function anvil(method: string, params: unknown[]): Promise<unknown> {
  // anvil-only methods are not in viem's typed RPC schema
  return (publicClient.request as (args: { method: string; params: unknown[] }) => Promise<unknown>)({ method, params });
}

export async function fundOnFork(account: Address, ethWei: bigint, usdc: bigint): Promise<void> {
  await anvil('anvil_setBalance', [account, numberToHex(ethWei)]);
  const slot = keccak256(
    encodeAbiParameters([{ type: 'address' }, { type: 'uint256' }], [account, USDC_BALANCES_SLOT]),
  );
  await anvil('anvil_setStorageAt', [USDC, slot, pad(numberToHex(usdc), { size: 32 })]);
}

/** Mines a block at the current wall-clock time, so calls see fresh timestamps on an idle fork. */
export async function mineOnFork(): Promise<void> {
  await anvil('evm_mine', []);
}
