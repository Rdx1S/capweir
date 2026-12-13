import { type Address, type Chain, keccak256, toBytes } from 'viem';
import { baseSepolia } from 'viem/chains';

export type Mode = 'local' | 'live';

/** `local`: an anvil fork of Base Sepolia with an in-process facilitator. `live`: Base Sepolia itself. */
export const MODE: Mode = process.env.DEMO_MODE === 'live' ? 'live' : 'local';

/** x402 network id (CAIP-2) of Base Sepolia. */
export const NETWORK = 'eip155:84532';

export const RPC_URL =
  MODE === 'live'
    ? (process.env.BASE_SEPOLIA_RPC_URL ?? 'https://sepolia.base.org')
    : (process.env.LOCAL_RPC_URL ?? 'http://127.0.0.1:8545');

export const FACILITATOR_URL = process.env.FACILITATOR_URL ?? 'https://x402.org/facilitator';
export const EXPLORER = 'https://sepolia.basescan.org';
/** Free Base Sepolia ETH and USDC for the relayer: 0.0001 ETH or 1 USDC per claim. */
export const FAUCET_URL = 'https://portal.cdp.coinbase.com/onchain-tools/faucet';

export const chain: Chain = { ...baseSepolia, rpcUrls: { default: { http: [RPC_URL] } } };

// Canonical contracts on Base Sepolia (a local fork has them too).
export const USDC: Address = '0x036CbD53842c5426634e7929541eC2318f3dCF7e';
/** Storage slot of FiatToken's balances mapping, used to fund accounts on a local fork. */
export const USDC_BALANCES_SLOT = 9n;
export const SAFE_L2_SINGLETON: Address = '0x29fcB43b46531BcA003ddC8FCB67FFE91900C762'; // Safe v1.4.1 (L2)
export const SAFE_PROXY_FACTORY: Address = '0x4e1DCf7AD4e460CfD30791CCC4F9c8a4f820ec67'; // v1.4.1
/** OP Stack predeploy that prices the L1 data fee of a transaction. */
export const GAS_PRICE_ORACLE: Address = '0x420000000000000000000000000000000000000F';

// Demo economics. USDC has 6 decimals.
export const PRICE = '$0.01';
export const POCKET_ID = keccak256(toBytes('research-agent'));
export const POCKET_CAP = 30_000n; // $0.03 per window
export const POCKET_PERIOD = Number(process.env.POCKET_PERIOD ?? (MODE === 'live' ? 60 : 15)); // seconds
export const VAULT_FUNDING = 500_000n; // keep $0.50 in the vault
export const ESCAPE_DELAY = 86_400; // EscapeHatchModule.MIN_DELAY
export const SERVER_PORT = Number(process.env.DEMO_PORT ?? 4402);

// What a first live run sends from the relayer, measured on a fork: 5 deploys, the Safe and the demo transactions,
// 11 transactions, about 9.8M gas and 52 KB of calldata, 3.5M and 16 KB of them for the 128s verifier, whose code is
// written out. Later runs reuse the contracts and need a fraction; the facilitator pays for x402.
export const RUN_GAS = 10_500_000n;
export const RUN_CALLDATA_BYTES = 55_000n;
