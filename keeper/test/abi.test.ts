import assert from 'node:assert/strict';
import { test } from 'node:test';
import type { Abi, AbiParameter } from 'viem';
import { escapeHatchAbi, pocketModuleAbi, safeAbi } from '../src/abi.ts';
import { artifact, skipChain } from './helpers.ts';

type Item = Abi[number];

/** Types, nesting, indexing and mutability: everything the encoding depends on, without names. */
function shape(item: Item): string {
  const params = (list: readonly AbiParameter[] | undefined): unknown =>
    (list ?? []).map((p) => ({
      type: p.type,
      indexed: item.type === 'event' ? Boolean((p as { indexed?: boolean }).indexed) : undefined,
      components: 'components' in p ? params(p.components) : undefined,
    }));
  return JSON.stringify({
    type: item.type,
    inputs: 'inputs' in item ? params(item.inputs) : undefined,
    outputs: 'outputs' in item ? params(item.outputs) : undefined,
    stateMutability: 'stateMutability' in item ? item.stateMutability : undefined,
  });
}

const name = (item: Item) => ('name' in item ? item.name : item.type);

test('the keeper ABIs match the compiled contracts', { skip: skipChain }, () => {
  const pairs: [Abi, string][] = [
    [pocketModuleAbi, 'PocketModule'],
    [escapeHatchAbi, 'EscapeHatchModule'],
    [safeAbi, 'Safe'],
  ];
  for (const [ours, contract] of pairs) {
    const compiled = artifact(contract).abi;
    for (const item of ours) {
      const match = compiled.find((c) => c.type === item.type && name(c) === name(item));
      assert.ok(match, `${contract} has no ${item.type} ${name(item)}`);
      assert.equal(shape(item), shape(match), `${contract}.${name(item)} differs from the artifact`);
    }
  }
});
