import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { type Alert, Keeper, parseConfig } from '../../keeper/src/index.ts';
import { EXPLORER, MODE, RPC_URL, chain } from './config.ts';
import type { Deployment } from './deploy.ts';
import type { DemoKeys } from './env.ts';
import { fail, info, warn } from './log.ts';

/** Alerts the demo shows: the keeper's summary and anything that needs a human. Refills are printed by the steps. */
function show(alert: Alert): void {
  if (alert.severity === 'critical') fail(`keeper alert: ${alert.message}`);
  else if (alert.severity === 'warn') warn(`keeper alert: ${alert.message}`);
  else if (alert.kind === 'watching') info(`keeper: ${alert.message}`);
}

/**
 * The keeper from keeper/, paid by the relayer: it refills the pocket, relays the post-quantum freeze after
 * simulating it, and reports what happens to the vault. Each run gives it a fresh state folder, removed on exit.
 */
export async function startKeeper(deployment: Deployment, keys: DemoKeys): Promise<Keeper> {
  const stateDir = mkdtempSync(join(tmpdir(), 'capweir-keeper-'));
  process.once('exit', () => rmSync(stateDir, { recursive: true, force: true }));
  const config = parseConfig(
    {
      rpcUrl: RPC_URL,
      chainId: chain.id,
      pocketModule: deployment.pocketModule,
      escapeHatch: deployment.escapeHatch,
      explorer: MODE === 'live' ? EXPLORER : undefined,
      safes: [{ address: deployment.safe, label: 'vault', pockets: ['research-agent'] }],
      // Every cent counts in a $0.03 pocket; a real budget would keep the default 25%.
      refill: { minRefill: '1%' },
    },
    stateDir,
  );
  return Keeper.create(config, {
    notifier: { notify: show },
    privateKey: keys.relayer,
    pollingInterval: MODE === 'local' ? 250 : 1000,
  });
}
