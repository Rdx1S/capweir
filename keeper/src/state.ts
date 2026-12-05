import { existsSync, mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { dirname } from 'node:path';
import type { Address, Hex } from 'viem';

export interface ObservedPocket {
  exists: boolean;
  frozen: boolean;
  agent?: Address;
  token?: Address;
  /** The cap in base units, as a decimal string. */
  cap?: string;
  period?: number;
}

/**
 * A vault as the keeper last saw it. Events keep it current, so the state read of each pass only reports what the
 * events missed: a reorganization, a gap in a provider's logs.
 */
export interface Observed {
  frozen: boolean;
  /** readyAt of the pending escape-hatch migration; 0 when none is pending. */
  migrationReadyAt: number;
  /** Reminder offsets (seconds before readyAt) already sent for that migration; -1 once its lapse was reported. */
  reminded: number[];
  /** readyAt of the pending recovery to the backup key; 0 when none is pending. Absent in older state files. */
  recoveryReadyAt?: number;
  /** Reminder offsets already sent for that recovery. */
  recoveryReminded?: number[];
  /** The backup post-quantum key the escape hatch names; the zero address when none. Absent in older state files. */
  backup?: Address;
  /** Sorted, checksummed. */
  owners: Address[];
  threshold: number;
  /** Sorted, checksummed. */
  modules: Address[];
  guard: Address;
  moduleGuard: Address;
  fallbackHandler: Address;
  pockets: Record<Hex, ObservedPocket>;
}

export interface SafeState {
  /** Last block whose events have been processed for this vault; absent before its first scan. */
  cursor?: string;
  /** Pockets learned from PocketSet events, beyond the ones in the config. */
  discovered: Hex[];
  /** Absent until the keeper has read the vault once: until then its events are taken in silently. */
  observed?: Observed;
}

/** A problem that is alerted once when it starts and once when it clears. */
export interface Condition {
  since: number;
  message: string;
}

export interface KeeperState {
  version: 1;
  chainId: number;
  safes: Record<string, SafeState>;
  conditions: Record<string, Condition>;
}

export function loadState(path: string, chainId: number): KeeperState {
  if (!existsSync(path)) return { version: 1, chainId, safes: {}, conditions: {} };
  const state = JSON.parse(readFileSync(path, 'utf8')) as KeeperState;
  if (state.version !== 1) throw new Error(`${path}: unknown state version ${String(state.version)}`);
  if (state.chainId !== chainId) throw new Error(`${path} belongs to chain ${state.chainId}, not ${chainId}`);
  state.safes ??= {};
  state.conditions ??= {};
  return state;
}

/** Writes the state atomically, so a crash never leaves a truncated file. */
export function saveState(path: string, state: KeeperState): void {
  mkdirSync(dirname(path), { recursive: true });
  const temporary = `${path}.${process.pid}.tmp`;
  writeFileSync(temporary, `${JSON.stringify(state, null, 2)}\n`);
  renameSync(temporary, path);
}

function running(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return (err as NodeJS.ErrnoException).code === 'EPERM';
  }
}

/**
 * Takes the lock beside a state file, so that two keepers never share one: they would alert twice and race for the
 * gas key's nonces. A lock left by a process that died is taken over. Returns the function that releases it.
 */
export function lockState(path: string): () => void {
  const lock = `${path}.lock`;
  mkdirSync(dirname(lock), { recursive: true });
  for (let attempt = 0; attempt < 2; attempt++) {
    try {
      writeFileSync(lock, String(process.pid), { flag: 'wx' });
      return () => rmSync(lock, { force: true });
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== 'EEXIST') throw err;
      const pid = Number(readFileSync(lock, 'utf8'));
      if (Number.isInteger(pid) && pid > 0 && pid !== process.pid && running(pid)) {
        throw new Error(
          `another keeper (pid ${pid}) is using ${path}: stop it first, or while it runs relay through its HTTP endpoint`,
        );
      }
      rmSync(lock, { force: true });
    }
  }
  throw new Error(`cannot lock ${path}`);
}
