// A local chain with the real contracts: Safe v1.4.1, PocketModule, EscapeHatchModule, a PQOwner holding an
// SLH-DSA-SHA2-128s key (signed through the SDK) and a mock ERC-20. Needs anvil and `forge build` in contracts/.
import { type ChildProcess, spawn, spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { type AddressInfo, createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  type Abi,
  type Address,
  type Hex,
  concatHex,
  createPublicClient,
  createTestClient,
  createWalletClient,
  encodeFunctionData,
  http,
  keccak256,
  parseEther,
  publicActions,
  slice,
  toBytes,
  zeroAddress,
} from 'viem';
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts';
import { foundry } from 'viem/chains';
import { generatePQKeyPair, packSafeSignatures, signForPQOwner } from '../../sdk/src/index.ts';
import { type KeeperConfig, parseConfig } from '../src/config.ts';

const OUT = fileURLToPath(new URL('../../contracts/out/', import.meta.url));

/** Why the chain tests cannot run here, or undefined when they can. */
export const skipChain: string | undefined = !existsSync(`${OUT}PocketModule.sol/PocketModule.json`)
  ? 'contract artifacts missing: run `forge build` in contracts/'
  : spawnSync('anvil', ['--version']).status !== 0
    ? 'anvil not found: install Foundry'
    : undefined;

const temporary: string[] = [];
process.once('exit', () => {
  for (const dir of temporary) rmSync(dir, { recursive: true, force: true });
});

/** A fresh folder in the system's temporary directory, removed when the test process exits. */
export function temporaryDir(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  temporary.push(dir);
  return dir;
}

export function artifact(contract: string): { abi: Abi; bytecode: Hex } {
  const json = JSON.parse(readFileSync(`${OUT}${contract}.sol/${contract}.json`, 'utf8'));
  return { abi: json.abi, bytecode: json.bytecode.object };
}

async function freePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const server = createServer();
    server.on('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const { port } = server.address() as AddressInfo;
      server.close(() => resolve(port));
    });
  });
}

export async function startAnvil(): Promise<{ rpcUrl: string; stop: () => void }> {
  const port = await freePort();
  const child: ChildProcess = spawn('anvil', ['--port', String(port), '--silent'], { stdio: 'ignore' });
  const rpcUrl = `http://127.0.0.1:${port}`;
  for (let i = 0; i < 100; i++) {
    try {
      const response = await fetch(rpcUrl, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'eth_chainId', params: [] }),
      });
      if (response.ok) return { rpcUrl, stop: () => child.kill() };
    } catch {
      // not listening yet
    }
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  child.kill();
  throw new Error('anvil did not start');
}

function clients(rpcUrl: string) {
  const chain = { ...foundry, rpcUrls: { default: { http: [rpcUrl] } } };
  const transport = http(rpcUrl);
  return {
    client: createPublicClient({ chain, transport, pollingInterval: 50 }),
    test: createTestClient({ chain, transport, mode: 'anvil' }).extend(publicActions),
    walletFor: (key: Hex) => createWalletClient({ chain, transport, account: privateKeyToAccount(key), pollingInterval: 50 }),
  };
}

export type Chain = Awaited<ReturnType<typeof deploy>>;

/** Deploys the shared contracts; vaults are created per test with `createVault`. */
export async function deploy(rpcUrl: string) {
  const abis = {
    safe: artifact('Safe').abi,
    factory: artifact('SafeProxyFactory').abi,
    pockets: artifact('PocketModule').abi,
    hatch: artifact('EscapeHatchModule').abi,
    setup: artifact('VaultSetup').abi,
    token: artifact('ERC20Mock').abi,
  };
  const { client, test, walletFor } = clients(rpcUrl);
  const deployerKey = generatePrivateKey();
  const ownerKey = generatePrivateKey();
  await test.setBalance({ address: privateKeyToAccount(deployerKey).address, value: parseEther('100') });
  const deployer = walletFor(deployerKey);
  const owner = privateKeyToAccount(ownerKey);

  const send = async (hash: Hex) => {
    const receipt = await client.waitForTransactionReceipt({ hash });
    if (receipt.status !== 'success') throw new Error(`transaction ${hash} reverted`);
    return receipt;
  };
  const create = async (contract: string, args: readonly unknown[] = []): Promise<Address> => {
    const { abi, bytecode } = artifact(contract);
    const receipt = await send(await deployer.deployContract({ abi, bytecode, args }));
    if (!receipt.contractAddress) throw new Error(`${contract} was not deployed`);
    return receipt.contractAddress;
  };

  const seed = slice(concatHex([keccak256(toBytes('keeper-test-a')), keccak256(toBytes('keeper-test-b'))]), 0, 48);
  const pqKeys = generatePQKeyPair(seed);
  const verifier = await create('SlhDsaSha2_128sVerifier');
  const pqOwner = await create('PQOwner', [verifier, pqKeys.publicKey]);
  const backupSeed = slice(concatHex([keccak256(toBytes('keeper-backup-a')), keccak256(toBytes('keeper-backup-b'))]), 0, 48);
  const backupKeys = generatePQKeyPair(backupSeed);
  const backupOwner = await create('PQOwner', [verifier, backupKeys.publicKey]);
  const pocketModule = await create('PocketModule');
  const escapeHatch = await create('EscapeHatchModule');
  const pqGuard = await create('PQGuard', [escapeHatch]);
  const vaultSetup = await create('VaultSetup');
  const singleton = await create('Safe');
  const factory = await create('SafeProxyFactory');
  const token = await create('ERC20Mock');
  let salt = 0n;

  const chain = {
    rpcUrl,
    chainId: foundry.id,
    client,
    test,
    walletFor,
    deployer,
    owner,
    pqOwner,
    /** A second PQOwner, kept out of the owners: the backup key of vaults created with `{ backup: true }`. */
    backupOwner,
    pocketModule,
    escapeHatch,
    pqGuard,
    token,
    send,

    /** A Safe owned by {owner, PQOwner} with threshold 1 (so tests sign with the ECDSA key alone, which the keeper
     *  reports as `ecdsa-quorum`), both modules
     *  enabled, the escape hatch armed with a one-day delay and both owners as guardians; with `backup`, the
     *  backup key named too. */
    async createVault({ backup = false } = {}): Promise<Address> {
      const setupData = encodeFunctionData({
        abi: abis.setup,
        functionName: 'setup',
        args: [pocketModule, escapeHatch, pqOwner, 86_400, backup ? backupOwner : zeroAddress, [owner.address, pqOwner], zeroAddress],
      });
      const initializer = encodeFunctionData({
        abi: abis.safe,
        functionName: 'setup',
        args: [[owner.address, pqOwner], 1n, vaultSetup, setupData, zeroAddress, zeroAddress, 0n, zeroAddress],
      });
      const { request, result } = await client.simulateContract({
        account: deployer.account,
        address: factory,
        abi: abis.factory,
        functionName: 'createProxyWithNonce',
        args: [singleton, initializer, salt++],
      });
      await send(await deployer.writeContract(request));
      return result as Address;
    },

    /** Executes a Safe transaction signed by the ECDSA owner, or with `asPq` by the PQOwner (SLH-DSA). */
    async execSafe(safe: Address, to: Address, data: Hex, { asPq = false } = {}): Promise<Hex> {
      const nonce = await client.readContract({ address: safe, abi: abis.safe, functionName: 'nonce' });
      const hash = (await client.readContract({
        address: safe,
        abi: abis.safe,
        functionName: 'getTransactionHash',
        args: [to, 0n, data, 0, 0n, 0n, 0n, zeroAddress, zeroAddress, nonce],
      })) as Hex;
      const signature = asPq
        ? packSafeSignatures([
            { signer: pqOwner, kind: 'contract', data: signForPQOwner(pqKeys.secretKey, { chainId: foundry.id, pqOwner, hash }) },
          ])
        : await owner.sign({ hash });
      const tx = await deployer.writeContract({
        address: safe,
        abi: abis.safe,
        functionName: 'execTransaction',
        args: [to, 0n, data, 0, 0n, 0n, 0n, zeroAddress, zeroAddress, signature],
      });
      await send(tx);
      return tx;
    },

    pocketCall(functionName: string, args: readonly unknown[]): Hex {
      return encodeFunctionData({ abi: abis.pockets, functionName, args });
    },

    hatchCall(functionName: string, args: readonly unknown[] = []): Hex {
      return encodeFunctionData({ abi: abis.hatch, functionName, args });
    },

    safeCall(functionName: string, args: readonly unknown[]): Hex {
      return encodeFunctionData({ abi: abis.safe, functionName, args });
    },

    async setPocket(safe: Address, label: string, agent: Address, cap: bigint, period: number): Promise<Hex> {
      const id = keccak256(toBytes(label));
      await chain.execSafe(safe, pocketModule, chain.pocketCall('setPocket', [id, agent, token, cap, period]));
      return id;
    },

    async mint(to: Address, amount: bigint): Promise<void> {
      await send(await deployer.writeContract({ address: token, abi: abis.token, functionName: 'mint', args: [to, amount] }));
    },

    async balance(of: Address): Promise<bigint> {
      return (await client.readContract({ address: token, abi: abis.token, functionName: 'balanceOf', args: [of] })) as bigint;
    },

    /** A funded account with its own key, for agents and keepers. */
    async account(): Promise<{ key: Hex; address: Address }> {
      const key = generatePrivateKey();
      const { address } = privateKeyToAccount(key);
      await test.setBalance({ address, value: parseEther('1') });
      return { key, address };
    },

    /** The agent sends `amount` of its pocket somewhere else. */
    async spend(agentKey: Hex, amount: bigint): Promise<void> {
      const sink = privateKeyToAccount(generatePrivateKey()).address;
      const wallet = walletFor(agentKey);
      await send(await wallet.writeContract({ address: token, abi: abis.token, functionName: 'transfer', args: [sink, amount] }));
    },

    /** Sends a call from any key, e.g. an agent freezing its own pocket or a relayer of our own. */
    async sendAs(key: Hex, to: Address, data: Hex): Promise<void> {
      await send(await walletFor(key).sendTransaction({ to, data }));
    },

    async advance(seconds: number): Promise<void> {
      await test.increaseTime({ seconds });
      await test.mine({ blocks: 1 });
    },

    async now(): Promise<bigint> {
      return (await client.getBlock()).timestamp;
    },

    /** The PQOwner's signature over Freeze(safe, freezeNonce, deadline). */
    async freezeSignature(safe: Address, deadline: bigint): Promise<Hex> {
      const hash = (await client.readContract({
        address: pocketModule,
        abi: abis.pockets,
        functionName: 'freezeDigest',
        args: [safe, deadline],
      })) as Hex;
      return signForPQOwner(pqKeys.secretKey, { chainId: foundry.id, pqOwner, hash });
    },

    /** The PQOwner's signature over Initiate(safe, nonce, deadline). */
    async initiateSignature(safe: Address, deadline: bigint): Promise<Hex> {
      const hash = (await client.readContract({
        address: escapeHatch,
        abi: abis.hatch,
        functionName: 'initiateDigest',
        args: [safe, deadline],
      })) as Hex;
      return signForPQOwner(pqKeys.secretKey, { chainId: foundry.id, pqOwner, hash });
    },

    /** The backup key's signature over Recover(safe, nonce, deadline). */
    async recoverSignature(safe: Address, deadline: bigint): Promise<Hex> {
      const hash = (await client.readContract({
        address: escapeHatch,
        abi: abis.hatch,
        functionName: 'recoverDigest',
        args: [safe, deadline],
      })) as Hex;
      return signForPQOwner(backupKeys.secretKey, { chainId: foundry.id, pqOwner: backupOwner, hash });
    },

    async transactionCount(address: Address): Promise<number> {
      return client.getTransactionCount({ address });
    },

    /** The Safe's module that precedes `module` in its linked list, for disableModule. */
    async previousModule(safe: Address, module: Address): Promise<Address> {
      const [modules] = (await client.readContract({
        address: safe,
        abi: abis.safe,
        functionName: 'getModulesPaginated',
        args: ['0x0000000000000000000000000000000000000001', 10n],
      })) as [Address[], Address];
      const i = modules.findIndex((m) => m.toLowerCase() === module.toLowerCase());
      return i <= 0 ? '0x0000000000000000000000000000000000000001' : modules[i - 1];
    },

    /** A keeper config for one vault, with its state in a fresh temporary folder. */
    config(safe: Address, extra: Record<string, unknown> = {}): KeeperConfig {
      const dir = temporaryDir('keeper-test-');
      return parseConfig(
        {
          rpcUrl,
          chainId: foundry.id,
          pocketModule,
          escapeHatch,
          pqGuard,
          pollSeconds: 5,
          safes: [{ address: safe, label: 'treasury', pockets: ['research-agent'] }],
          ...extra,
        },
        dir,
      );
    },
  };
  return chain;
}
