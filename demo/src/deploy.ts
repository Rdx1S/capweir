import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { type Address, type Hex, encodeFunctionData, zeroAddress } from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import { generatePQKeyPair } from '../../sdk/src/index.ts';
import { abis, artifact } from './artifacts.ts';
import { publicClient, walletFor } from './chain.ts';
import { ESCAPE_DELAY, MODE, SAFE_L2_SINGLETON, SAFE_PROXY_FACTORY } from './config.ts';
import type { DemoKeys } from './env.ts';
import { info } from './log.ts';

export interface Deployment {
  chainId: number;
  verifier: Address;
  pocketModule: Address;
  escapeHatch: Address;
  vaultSetup: Address;
  pqOwner: Address;
  pqPublicKey: Hex;
  safe: Address;
  owner: Address;
}

const FILE = fileURLToPath(new URL(`../deployments/${MODE === 'live' ? 'base-sepolia' : 'local'}.json`, import.meta.url));

async function hasCode(address: Address): Promise<boolean> {
  const code = await publicClient.getCode({ address });
  return code !== undefined && code !== '0x';
}

/** Reuses the saved vault when it still exists on-chain for the same keys; otherwise deploys a fresh one. */
export async function ensureDeployment(keys: DemoKeys): Promise<{ deployment: Deployment; fresh: boolean }> {
  const owner = privateKeyToAccount(keys.owner).address;
  const { publicKey } = generatePQKeyPair(keys.pqSeed);
  if (existsSync(FILE)) {
    const saved: Deployment = JSON.parse(readFileSync(FILE, 'utf8'));
    if (saved.owner === owner && saved.pqPublicKey === publicKey && (await hasCode(saved.safe))) {
      return { deployment: saved, fresh: false };
    }
  }

  const relayer = walletFor(keys.relayer);
  const deploy = async (contract: string, args: readonly unknown[] = []): Promise<Address> => {
    const { abi, bytecode } = artifact(contract);
    const hash = await relayer.deployContract({ abi, bytecode, args, chain: relayer.chain, account: relayer.account });
    const receipt = await publicClient.waitForTransactionReceipt({ hash });
    if (!receipt.contractAddress) throw new Error(`${contract} deployment failed`);
    info(`deployed ${contract.padEnd(24)} ${receipt.contractAddress}`);
    return receipt.contractAddress;
  };

  const verifier = await deploy('SlhDsaSha2_128sVerifier');
  const pocketModule = await deploy('PocketModule');
  const escapeHatch = await deploy('EscapeHatchModule');
  const vaultSetup = await deploy('VaultSetup');
  const pqOwner = await deploy('PQOwner', [verifier, publicKey]);

  // One transaction: Safe proxy + owners {ECDSA, PQOwner} with threshold 2 + modules + escape hatch + guardians.
  const setupData = encodeFunctionData({
    abi: abis.vaultSetup,
    functionName: 'setup',
    // No backup post-quantum key: a real vault names one (a second PQOwner whose key stays offline), or losing the
    // PQ key locks it. No PQGuard: with a single ECDSA owner and threshold 2 every Safe transaction already needs
    // the PQ key.
    args: [pocketModule, escapeHatch, pqOwner, ESCAPE_DELAY, zeroAddress, [owner, pqOwner], zeroAddress],
  });
  const initializer = encodeFunctionData({
    abi: abis.safe,
    functionName: 'setup',
    args: [[owner, pqOwner], 2n, vaultSetup, setupData, zeroAddress, zeroAddress, 0n, zeroAddress],
  });
  const { result, request } = await publicClient.simulateContract({
    account: relayer.account,
    address: SAFE_PROXY_FACTORY,
    abi: abis.factory,
    functionName: 'createProxyWithNonce',
    args: [SAFE_L2_SINGLETON, initializer, BigInt(Date.now())],
  });
  const hash = await relayer.writeContract(request);
  await publicClient.waitForTransactionReceipt({ hash });
  const safe = result as Address;
  info(`created Safe vault${' '.repeat(10)} ${safe}`);

  const deployment: Deployment = {
    chainId: publicClient.chain.id,
    verifier,
    pocketModule,
    escapeHatch,
    vaultSetup,
    pqOwner,
    pqPublicKey: publicKey,
    safe,
    owner,
  };
  mkdirSync(fileURLToPath(new URL('../deployments/', import.meta.url)), { recursive: true });
  writeFileSync(FILE, `${JSON.stringify(deployment, null, 2)}\n`);
  return { deployment, fresh: true };
}
