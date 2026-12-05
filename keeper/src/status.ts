import { formatEther, zeroAddress } from 'viem';
import { duration, sameAddress, tokenAmount, utc } from './format.ts';
import type { Keeper, Snapshot } from './keeper.ts';

/** A plain-text report of every watched vault: owners, brakes, escape hatch, vault balances and pockets. */
export async function statusReport(keeper: Keeper, snapshot: Snapshot): Promise<string> {
  const lines: string[] = [`chain ${keeper.config.chainId} · block ${snapshot.block} · ${utc(snapshot.time)}`];
  if (keeper.address === undefined) {
    lines.push('keeper: no KEEPER_PRIVATE_KEY, so it only watches');
  } else {
    const balance = snapshot.keeperBalance === undefined ? '' : ` · ${formatEther(snapshot.keeperBalance)} ETH for gas`;
    lines.push(`keeper ${keeper.address}${balance}`);
  }

  for (const view of snapshot.safes) {
    const safe = view.config;
    const hatch = view.hatch;
    lines.push('', `${safe.label}  ${safe.address}`);
    lines.push(`  owners        ${view.threshold} of ${view.owners.length}: ${view.owners.join(', ')}`);
    const others = view.modules.filter(
      (m) => !sameAddress(m, keeper.config.pocketModule) && !sameAddress(m, keeper.config.escapeHatch),
    );
    if (others.length > 0) lines.push(`  other modules ${others.join(', ')} (each can move funds without the owners)`);
    if (view.guard !== zeroAddress) {
      const name = keeper.config.pqGuard !== undefined && sameAddress(view.guard, keeper.config.pqGuard) ? ' (PQGuard)' : '';
      lines.push(`  guard         ${view.guard}${name}`);
    }
    if (view.moduleGuard !== zeroAddress) lines.push(`  module guard  ${view.moduleGuard}`);
    lines.push(`  fallback      ${view.fallbackHandler === zeroAddress ? 'none' : view.fallbackHandler}`);
    lines.push(
      `  brakes        ${view.frozen ? 'FROZEN' : 'not frozen'} · freeze nonce ${view.freezeNonce}` +
        (view.pocketsEnabled ? '' : ' · PocketModule NOT enabled'),
    );
    const armed = !hatch.enabled
      ? 'EscapeHatchModule NOT enabled'
      : hatch.pqOwner === zeroAddress
        ? 'NOT configured'
        : `PQOwner ${hatch.pqOwner}${hatch.pqOwnerIsOwner ? '' : ' (NOT an owner)'} · delay ${duration(hatch.delay)} · nonce ${hatch.nonce}`;
    lines.push(`  escape hatch  ${armed}`);
    const pending = (readyAt: number, label: string, effect: string) => {
      if (readyAt === 0) return;
      const lapsesAt = readyAt + hatch.delay;
      if (snapshot.time > lapsesAt) {
        lines.push(`                ${label} LAPSED at ${utc(lapsesAt)}: not executed in time; it can be started again`);
        return;
      }
      const when = readyAt > snapshot.time ? `in ${duration(readyAt - snapshot.time)}` : 'now';
      lines.push(`                ${label} PENDING: anyone can ${effect} from ${utc(readyAt)} (${when}) until ${utc(lapsesAt)}`);
    };
    pending(hatch.readyAt, 'MIGRATION', 'execute it');
    lines.push(
      `  backup key    ${hatch.backup === zeroAddress ? 'none: losing the PQOwner\'s key would lock the vault' : `${hatch.backup} · nonce ${hatch.recoveryNonce}`}`,
    );
    pending(hatch.recoveryReadyAt, 'RECOVERY', 'make it the PQOwner');
    for (const [token, balance] of view.vault) {
      const shown = balance === undefined ? `cannot read ${token}` : tokenAmount(balance, await keeper.token(token));
      lines.push(`  vault         ${shown}`);
    }
    if (view.pockets.length === 0) {
      lines.push('  pockets       none known: list them in the config, or set fromBlock to discover them');
    }
    for (const pocket of view.pockets) {
      if (pocket.agent === zeroAddress) {
        lines.push(`  pocket ${pocket.label}: not set on chain`);
        continue;
      }
      const token = await keeper.token(pocket.token);
      if (pocket.error !== undefined) {
        lines.push(`  pocket ${pocket.label}: cannot be read (${pocket.error})`);
        continue;
      }
      const end = pocket.windowStart + pocket.period;
      const window =
        pocket.windowStart === 0
          ? 'no window yet'
          : end > snapshot.time
            ? `${tokenAmount(pocket.toppedUp, token)} topped up this window, which resets in ${duration(end - snapshot.time)}`
            : 'window over: the next refill opens a new one';
      lines.push(`  pocket ${pocket.label}${pocket.frozen ? ' (FROZEN)' : ''}${pocket.configured ? '' : ' (discovered)'}`);
      lines.push(
        `      agent ${pocket.agent} holds ${tokenAmount(pocket.balance ?? 0n, token)}; cap ${tokenAmount(pocket.cap, token)} per ${duration(pocket.period)}`,
      );
      lines.push(`      ${window} · refillable now ${tokenAmount(pocket.refillable ?? 0n, token)}`);
    }
  }

  for (const { config, error } of snapshot.failed) lines.push('', `${config.label}  ${config.address}`, `  cannot be read: ${error}`);
  const open = Object.values(keeper.conditions);
  if (open.length > 0) {
    lines.push('', 'Open problems, as of the keeper\'s last run:');
    for (const condition of open) lines.push(`  - ${condition.message} (since ${utc(condition.since)})`);
  }
  return lines.join('\n');
}
