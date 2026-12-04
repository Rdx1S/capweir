import { privateKeyToAccount } from 'viem/accounts';
import { ENV_PATH, createEnvFile, loadKeys } from './env.ts';

const created = createEnvFile();
const keys = loadKeys();
console.log(created ? `Wrote ${ENV_PATH} with fresh testnet keys.` : `${ENV_PATH} already exists, keeping it.`);
console.log(`\nRelayer (the only account to fund): ${privateKeyToAccount(keys.relayer).address}`);
console.log('Live mode needs, on Base Sepolia:');
console.log('  · ~0.01 ETH for gas   https://docs.base.org/base-chain/tools/network-faucets');
console.log('  · ~1 USDC for the vault   https://faucet.circle.com (network: Base Sepolia)');
console.log('Local mode needs nothing: run `npm run fork` in another terminal, then `npm run demo:local`.');
