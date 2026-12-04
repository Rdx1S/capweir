import { randomBytes } from 'node:crypto';
import { existsSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { type Address, type Hex, bytesToHex, isAddress, isHex, size } from 'viem';
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts';

export const ENV_PATH = fileURLToPath(new URL('../.env', import.meta.url));

export interface DemoKeys {
  /** Deploys, relays and keeps pockets topped up. Needs ETH, and USDC to fund the vault (live mode). */
  relayer: Hex;
  /** The human's ECDSA key: a stand-in for a hardware wallet. Never needs ETH. */
  owner: Hex;
  /** The agent's hot pocket wallet. Never needs ETH: x402 settlement is paid by the facilitator. */
  agent: Hex;
  /** Receives the x402 payments. */
  merchant: Address;
  /** 48-byte seed of the SLH-DSA root key. In production it lives offline. */
  pqSeed: Hex;
}

/** Writes a fresh demo/.env with random keys. Never overwrites an existing file. */
export function createEnvFile(): boolean {
  if (existsSync(ENV_PATH)) return false;
  const merchant = privateKeyToAccount(generatePrivateKey()).address;
  const lines = [
    '# Capweir demo keys. Testnet only. Never commit this file.',
    `RELAYER_PRIVATE_KEY=${generatePrivateKey()}`,
    `OWNER_PRIVATE_KEY=${generatePrivateKey()}`,
    `AGENT_PRIVATE_KEY=${generatePrivateKey()}`,
    `MERCHANT_ADDRESS=${merchant}`,
    `PQ_SEED=${bytesToHex(randomBytes(48))}`,
    '',
  ];
  writeFileSync(ENV_PATH, lines.join('\n'), { mode: 0o600 });
  return true;
}

function required(name: string): string {
  const value = process.env[name];
  if (!value) throw new Error(`${name} is missing in demo/.env (run \`npm run init\`)`);
  return value;
}

function privateKey(name: string): Hex {
  const value = required(name);
  if (!isHex(value) || size(value) !== 32) throw new Error(`${name} must be a 32-byte hex private key`);
  return value;
}

export function loadKeys(): DemoKeys {
  if (!existsSync(ENV_PATH)) throw new Error('demo/.env not found: run `npm run init` first');
  process.loadEnvFile(ENV_PATH);
  const merchant = required('MERCHANT_ADDRESS');
  if (!isAddress(merchant)) throw new Error('MERCHANT_ADDRESS must be an address');
  const pqSeed = required('PQ_SEED');
  if (!isHex(pqSeed) || size(pqSeed) !== 48) throw new Error('PQ_SEED must be 48 bytes of hex');
  return {
    relayer: privateKey('RELAYER_PRIVATE_KEY'),
    owner: privateKey('OWNER_PRIVATE_KEY'),
    agent: privateKey('AGENT_PRIVATE_KEY'),
    merchant,
    pqSeed,
  };
}
