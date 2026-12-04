import { privateKeyToAccount } from 'viem/accounts';
import { FAUCET_URL } from './config.ts';
import { ENV_PATH, createEnvFile, loadKeys } from './env.ts';

const created = createEnvFile();
const keys = loadKeys();
console.log(created ? `Wrote ${ENV_PATH} with fresh testnet keys.` : `${ENV_PATH} already exists, keeping it.`);
console.log(`\nRelayer (the only account to fund): ${privateKeyToAccount(keys.relayer).address}`);
console.log('Live mode needs test tokens on Base Sepolia, free from a faucet:');
console.log(`  · ~0.0002 ETH for gas: two claims at ${FAUCET_URL}`);
console.log('    (a first run costs about 0.00005 ETH at 0.006 gwei; the demo checks against current fees)');
console.log('  · ~1 USDC for the vault: one claim at the same faucet, or https://faucet.circle.com (Base Sepolia)');
console.log('Local mode needs nothing: run `npm run fork` in another terminal, then `npm run demo:local`.');
