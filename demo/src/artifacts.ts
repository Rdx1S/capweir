import { existsSync, readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import type { Abi, Hex } from 'viem';

const OUT_DIR = fileURLToPath(new URL('../../contracts/out/', import.meta.url));

export interface Artifact {
  abi: Abi;
  bytecode: Hex;
}

const cache = new Map<string, Artifact>();

/** Loads a Foundry artifact from contracts/out (run `forge build` in contracts/ first). */
export function artifact(contract: string, file = `${contract}.sol`): Artifact {
  const key = `${file}/${contract}`;
  const hit = cache.get(key);
  if (hit) return hit;
  const path = `${OUT_DIR}${file}/${contract}.json`;
  if (!existsSync(path)) throw new Error(`artifact ${key} not found: run \`forge build\` in contracts/`);
  const json = JSON.parse(readFileSync(path, 'utf8'));
  const loaded: Artifact = { abi: json.abi, bytecode: json.bytecode.object };
  cache.set(key, loaded);
  return loaded;
}

export const abis = {
  get safe() {
    return artifact('Safe').abi;
  },
  get factory() {
    return artifact('SafeProxyFactory').abi;
  },
  get pockets() {
    return artifact('PocketModule').abi;
  },
  get hatch() {
    return artifact('EscapeHatchModule').abi;
  },
  get vaultSetup() {
    return artifact('VaultSetup').abi;
  },
};
