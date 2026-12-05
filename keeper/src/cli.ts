import { existsSync, readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { parseArgs } from 'node:util';
import { type Hex, bytesToHex, isHex, size } from 'viem';
import { errorMessage } from './abi.ts';
import { ConsoleNotifier, Notifiers, WebhookNotifier } from './alerts.ts';
import { ConfigError, type KeeperConfig, loadConfig } from './config.ts';
import { short } from './format.ts';
import { Keeper } from './keeper.ts';
import { InputError, type RelayResult, parseFreezeRequest, parseInitiateRequest, parseRecoverRequest } from './relay.ts';
import { startHttpServer } from './server.ts';
import { lockState } from './state.ts';
import { statusReport } from './status.ts';

const USAGE = `Keeps vaults' agent pockets topped up, watches the vaults and relays signed brakes.

Usage: node src/cli.ts <command> [options]

Commands:
  run              refill and watch until stopped; serves /health and /relay/* if the config has "http"
  once             one pass (events, checks, refills), then exit: for cron or a first look
  status           print each vault: owners, brakes, escape hatch, vault balances and pockets
  relay-freeze     --safe <address> --guardian <address> --deadline <unix seconds> --signature <hex | @file>
  relay-initiate   --safe <address> --deadline <unix seconds> --signature <hex | @file>
  relay-recover    --safe <address> --deadline <unix seconds> --signature <hex | @file> (the backup key's)

Options:
  --config <file>  the keeper's config (default: keeper.json)
  --env <file>     environment file (default: .env next to the config), read for KEEPER_PRIVATE_KEY,
                   KEEPER_RPC_URL and webhook secrets used as \${NAME} in the config
  --json           print alerts as JSON lines
  --verbose        also print sent transactions, retries and failed ticks

Without KEEPER_PRIVATE_KEY the keeper only watches: no refills and no relaying.`;

function privateKeyFromEnv(): Hex | undefined {
  const value = process.env.KEEPER_PRIVATE_KEY;
  if (value === undefined || value === '') return undefined;
  if (!isHex(value) || size(value) !== 32) throw new ConfigError('KEEPER_PRIVATE_KEY must be a 32-byte hex private key');
  return value;
}

/** A signature given inline as hex, or as @file holding hex (the Rust signer's output) or raw bytes. */
function signatureArg(value: string | undefined): string | undefined {
  if (value === undefined || !value.startsWith('@')) return value;
  const bytes = readFileSync(value.slice(1));
  const text = bytes.toString('utf8').trim();
  if (/^(0x)?[0-9a-fA-F]+$/.test(text)) return text.startsWith('0x') ? text : `0x${text}`;
  return bytesToHex(bytes);
}

function describe(result: RelayResult): string {
  switch (result.status) {
    case 'sent':
      return `sent: ${result.tx} (${result.gasUsed.toLocaleString()} gas)`;
    case 'pending':
      return `sent but not mined yet, even at raised fees: ${result.tx}`;
    case 'already-frozen':
      return 'nothing sent: the vault is already frozen';
    case 'already-pending':
      return `nothing sent: a migration is already pending (ready at unix ${result.readyAt})`;
    case 'rejected':
      return `rejected by simulation, nothing sent: ${result.reason}`;
  }
}

/** For error output: the RPC URL may carry an API key. */
let loaded: KeeperConfig | undefined;
const scrub = (text: string) => (loaded ? text.split(loaded.rpcUrl).join('<rpc url>') : text);

async function main(): Promise<number> {
  const { values, positionals } = parseArgs({
    allowPositionals: true,
    options: {
      config: { type: 'string', short: 'c' },
      env: { type: 'string' },
      json: { type: 'boolean' },
      verbose: { type: 'boolean', short: 'v' },
      safe: { type: 'string' },
      guardian: { type: 'string' },
      deadline: { type: 'string' },
      signature: { type: 'string' },
      help: { type: 'boolean', short: 'h' },
    },
  });
  const command = positionals[0];
  if (values.help || command === undefined) {
    console.log(USAGE);
    return command === undefined && !values.help ? 1 : 0;
  }
  if (!['run', 'once', 'status', 'relay-freeze', 'relay-initiate', 'relay-recover'].includes(command)) {
    throw new ConfigError(`unknown command "${command}" (see --help)`);
  }

  const configPath = resolve(values.config ?? 'keeper.json');
  const envPath = resolve(values.env ?? `${dirname(configPath)}/.env`);
  if (existsSync(envPath)) process.loadEnvFile(envPath);
  else if (values.env !== undefined) throw new ConfigError(`${envPath} not found`);
  const config = loadConfig(configPath);
  loaded = config;
  const privateKey = privateKeyFromEnv();
  // Everything but `status` may send transactions or alerts: one process per state file and key.
  const unlock = command === 'status' ? () => {} : lockState(config.stateFile);

  const notifiers = new Notifiers([
    new ConsoleNotifier({ json: values.json, explorer: config.explorer }),
    ...config.webhooks.map((hook) => new WebhookNotifier(hook, config.explorer)),
  ]);
  const log = values.verbose ? (line: string) => console.error(`  · ${scrub(line)}`) : undefined;
  const keeper = await Keeper.create(config, { notifier: notifiers, privateKey, log });

  try {
    switch (command) {
      case 'status':
        console.log(await statusReport(keeper, await keeper.status()));
        return 0;
      case 'once': {
        const report = await keeper.tick();
        console.error(`block ${report.block}: ${report.events} event(s), ${report.refills.length} refill(s), ${report.alerts.length} alert(s)`);
        return 0;
      }
      case 'relay-freeze':
      case 'relay-initiate':
      case 'relay-recover': {
        const fields = { safe: values.safe, deadline: values.deadline, signature: signatureArg(values.signature) };
        const result =
          command === 'relay-freeze'
            ? await keeper.relayFreeze(parseFreezeRequest({ ...fields, guardian: values.guardian }))
            : command === 'relay-initiate'
              ? await keeper.relayInitiate(parseInitiateRequest(fields))
              : await keeper.relayRecover(parseRecoverRequest(fields));
        console.log(describe(result));
        return result.status === 'rejected' ? 2 : 0;
      }
      default: {
        const watching = config.safes.map((s) => s.label).join(', ');
        console.error(
          keeper.address === undefined
            ? `Watching ${watching} on chain ${config.chainId} without a key: alerts only, no refills, no relaying.`
            : `Watching ${watching} on chain ${config.chainId}; refills and relays are paid by ${short(keeper.address)}.`,
        );
        const server = config.http ? await startHttpServer(keeper, config.http) : undefined;
        if (server) console.error(`Health at ${server.url}/health${keeper.address ? `, relay at ${server.url}/relay/{freeze,initiate,recover}` : ''}.`);
        const controller = new AbortController();
        for (const signal of ['SIGINT', 'SIGTERM'] as const) process.once(signal, () => controller.abort());
        await keeper.run(controller.signal);
        await server?.close();
        return 0;
      }
    }
  } finally {
    await notifiers.flush();
    unlock();
  }
}

main().then(
  (code) => process.exit(code),
  (err: unknown) => {
    const known = err instanceof ConfigError || err instanceof InputError;
    console.error(scrub(known ? `error: ${(err as Error).message}` : `error: ${errorMessage(err)}`));
    if (!known && process.env.DEBUG) console.error(scrub(err instanceof Error ? (err.stack ?? err.message) : String(err)));
    process.exit(1);
  },
);
