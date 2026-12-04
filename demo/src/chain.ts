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
  parseAbi,
} from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import {
  EXPLORER,
  GAS_PRICE_ORACLE,
  MODE,
  RPC_URL,
  RUN_CALLDATA_BYTES,
  RUN_GAS,
  USDC,
  USDC_BALANCES_SLOT,
  chain,
} from './config.ts';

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

const gasPriceOracleAbi = parseAbi(['function getL1FeeUpperBound(uint256 unsignedTxSize) view returns (uint256)']);

/** Upper bound for what one demo run costs the relayer at current fees: L2 gas plus L1 data, with a 50% margin. */
export async function runCost(): Promise<bigint> {
  const [{ maxFeePerGas }, l1Fee] = await Promise.all([
    publicClient.estimateFeesPerGas(),
    publicClient.readContract({
      address: GAS_PRICE_ORACLE,
      abi: gasPriceOracleAbi,
      functionName: 'getL1FeeUpperBound',
      args: [RUN_CALLDATA_BYTES],
    }),
  ]);
  return ((RUN_GAS * maxFeePerGas + l1Fee) * 3n) / 2n;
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
