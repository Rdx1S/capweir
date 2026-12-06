// Mutation-tests the conditions and the assembly of one contract: what scripts/mutation-test.sh (slither-mutate)
// leaves out. That tool never changes a comparison of two addresses, its change to a comparison inside
// `return a && b` does not compile, of a chain of || or && it changes the first operator and drops the rest, and it
// does not touch assembly, where the verifiers do their work.
//
// This one works on the text of the contract. One at a time it
//   - swaps each ==, != for the other, and each <, <=, >, >= for its neighbour and for its opposite;
//   - swaps each && and ||, and takes each operand of such a chain out (false in a ||, true in a &&);
//   - drops each `!`, swaps true and false, and swaps + with - and * with / between two operands;
//   - in assembly: swaps lt and gt, add and sub, mul and div, shl and shr, and with or, turns eq into sub (its
//     opposite as a condition), drops each iszero, takes out each check that only reverts, and moves each number
//     below 2^32 by one, up and down;
// builds the result and runs the given suites on it. UNCAUGHT is a change they still pass: behaviour that no test
// pins. A change that compiles to the same bytecode cannot matter and is not run.
//
// It works on a copy of the project, with the suites given cheapest first: a change is caught by the first that
// fails. Run it with the machine otherwise idle; a contract takes from minutes to an hour.
//
// Usage: node scripts/mutate-operators.mts <contract> <suites>... [--list] [--all] [--lines=from-to]
//   <suites>   forge --match-contract patterns, each run only if the ones before it passed
//   --list     print the changes and run nothing
//   --all      print every change with its outcome, not only the uncaught
//   --lines    only the changes that start on these lines of the contract
//
//   node scripts/mutate-operators.mts EscapeHatchModule EscapeHatchRulesTest 'EscapeHatchModuleTest|BackupRecoveryTest'
//   node scripts/mutate-operators.mts PocketModule PocketModuleTest
import { spawnSync } from 'node:child_process';
import { cpSync, existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';

interface Mutant {
  /** The text from `start` up to `end` is replaced by `text`. */
  start: number;
  end: number;
  text: string;
}

/** Seconds one run of a suite may take; a change that makes a loop endless ends here, and counts as caught. */
const TIMEOUT = Number(process.env.MUTATION_TIMEOUT ?? 900);
const CONTRACTS = fileURLToPath(new URL('..', import.meta.url));

/**
 * The source twice, offsets unchanged: its Solidity with the comments, string literals, assembly blocks, pragmas
 * and imports blanked, and the inside of its assembly blocks with everything else blanked.
 */
function codeOnly(source: string): { solidity: string; assembly: string } {
  const out = [...source];
  const inner = source.replace(/[^\n]/g, ' ').split('');
  const blank = (from: number, to: number) => {
    for (let i = from; i < to; i++) if (out[i] !== '\n') out[i] = ' ';
  };
  for (let i = 0; i < source.length; ) {
    const two = source.slice(i, i + 2);
    const quote = source[i];
    let end = i + 1;
    if (two === '//') end = source.indexOf('\n', i) === -1 ? source.length : source.indexOf('\n', i);
    else if (two === '/*') end = source.indexOf('*/', i + 2) === -1 ? source.length : source.indexOf('*/', i + 2) + 2;
    else if (quote === '"' || quote === "'") {
      while (end < source.length && source[end] !== quote) end += source[end] === '\\' ? 2 : 1;
      end += 1;
    } else {
      i = end;
      continue;
    }
    blank(i, end);
    i = end;
  }
  const code = out.join('');
  for (const match of code.matchAll(/\bassembly\b[^{;]*\{/g)) {
    let end = match.index + match[0].length;
    for (let depth = 1; end < code.length && depth > 0; end++) {
      if (code[end] === '{') depth++;
      else if (code[end] === '}') depth--;
    }
    for (let i = match.index + match[0].length; i < end - 1; i++) inner[i] = code[i];
    blank(match.index, end);
  }
  for (const match of code.matchAll(/^[ \t]*(?:pragma|import)\b[^;]*;/gm)) blank(match.index, match.index + match[0].length);
  return { solidity: out.join(''), assembly: inner.join('') };
}

const SWAPS: Record<string, string[]> = {
  '==': ['!='],
  '!=': ['=='],
  '<': ['<=', '>='],
  '<=': ['<', '>'],
  '>': ['>=', '<='],
  '>=': ['>', '<'],
  '&&': ['||'],
  '||': ['&&'],
  true: ['false'],
  false: ['true'],
  '+': ['-'],
  '-': ['+'],
  '*': ['/'],
  '/': ['*'],
};

/** In assembly. `sub` is zero where `eq` is not, so as a condition it is the opposite. */
const YUL_SWAPS: Record<string, string> = {
  lt: 'gt',
  gt: 'lt',
  add: 'sub',
  sub: 'add',
  mul: 'div',
  div: 'mul',
  shl: 'shr',
  shr: 'shl',
  and: 'or',
  or: 'and',
  eq: 'sub',
};

/** Where the bracket that opens at `open` closes. */
function closing(code: string, open: number): number {
  let depth = 0;
  for (let i = open; i < code.length; i++) {
    if (code[i] === '(') depth++;
    else if (code[i] === ')' && --depth === 0) return i;
  }
  return code.length;
}

/**
 * One side of the && or || at `at`: where that operand starts and ends in `code`. It ends at the bracket that
 * holds the chain, at the end of a statement or an argument, and at an operator that binds no tighter.
 */
function operand(code: string, at: number, operator: string, side: 'left' | 'right'): [number, number] {
  const looser = (two: string) => two === '||' || (two === '&&' && operator === '&&');
  let depth = 0;
  if (side === 'left') {
    let start = 0;
    for (let i = at - 1; i >= 0; i--) {
      const c = code[i];
      if (c === ')' || c === ']') depth++;
      else if (c === '(' || c === '[') {
        if (depth === 0) {
          start = i + 1;
          break;
        }
        depth--;
      } else if (depth === 0) {
        const assignment = c === '=' && !'=!<>'.includes(code[i - 1]) && !'=>'.includes(code[i + 1]);
        const returned = code.slice(i - 5, i + 1) === 'return' && !/\w/.test(code[i - 6] ?? ' ') && !/\w/.test(code[i + 1]);
        if (';{},?:'.includes(c) || looser(code.slice(i - 1, i + 1)) || assignment || returned) {
          start = i + 1;
          break;
        }
      }
    }
    while (/\s/.test(code[start])) start++;
    let end = at;
    while (/\s/.test(code[end - 1])) end--;
    return [start, end];
  }
  let end = code.length;
  for (let i = at + 2; i < code.length; i++) {
    const c = code[i];
    if (c === '(' || c === '[') depth++;
    else if (c === ')' || c === ']') {
      if (depth === 0) {
        end = i;
        break;
      }
      depth--;
    } else if (depth === 0 && (';{},?:'.includes(c) || looser(code.slice(i, i + 2)))) {
      end = i;
      break;
    }
  }
  let start = at + 2;
  while (/\s/.test(code[start])) start++;
  while (/\s/.test(code[end - 1])) end--;
  return [start, end];
}

function mutantsOf(source: string): Mutant[] {
  const { solidity: code, assembly } = codeOnly(source);
  const found: Mutant[] = [];
  const add = (start: number, end: number, text: string) => {
    if (start >= end || source.slice(start, end) === text) return;
    if (!found.some((other) => other.start === start && other.end === end && other.text === text)) found.push({ start, end, text });
  };
  // Comparisons, && and ||, true and false: each for its counterparts. `=>`, shifts and assignments are other tokens.
  for (const match of code.matchAll(/(?<![<>=!])(?:==|!=|<=|>=|<|>)(?![<>=])|&&|\|\||\b(?:true|false)\b/g)) {
    for (const other of SWAPS[match[0]]) add(match.index, match.index + match[0].length, other);
  }
  // An operator of arithmetic between two operands, as the formatter writes it: a space on each side.
  for (const match of code.matchAll(/(?<=[\w)\]] )[-+*/](?= [\w(])/g)) add(match.index, match.index + 1, SWAPS[match[0]][0]);
  // Each operand of a chain taken out of it.
  for (const match of code.matchAll(/&&|\|\|/g)) {
    for (const side of ['left', 'right'] as const) {
      const [start, end] = operand(code, match.index, match[0], side);
      add(start, end, match[0] === '&&' ? 'true' : 'false');
    }
  }
  // A negation dropped.
  for (const match of code.matchAll(/!(?=[\w(])/g)) add(match.index, match.index + 1, '');

  // Assembly: a function for its counterpart.
  for (const match of assembly.matchAll(/\b(?:lt|gt|add|sub|mul|div|shl|shr|and|or|eq)(?=\()/g)) {
    add(match.index, match.index + match[0].length, YUL_SWAPS[match[0]]);
  }
  // iszero(x) for x.
  for (const match of assembly.matchAll(/\biszero\(/g)) {
    const open = match.index + match[0].length - 1;
    const close = closing(assembly, open);
    add(match.index, close + 1, source.slice(open + 1, close));
  }
  // A check that only reverts, `if x { revert(...) }`, for `pop(x)`: x still runs, and nothing depends on it.
  const reverts: [number, number][] = [];
  for (const match of assembly.matchAll(/\bif\b([^{}]*)\{\s*revert\([^{}]*\)\s*\}/g)) {
    add(match.index, match.index + match[0].length, `pop(${source.slice(match.index + 2, match.index + 2 + match[1].length).trim()})`);
    reverts.push([match.index + 2 + match[1].length, match.index + match[0].length]);
  }
  // A number one up and one down: an offset, a size, a count. Larger ones are masks. What a revert returns is
  // left alone, since the tests ask only whether it reverted.
  for (const match of assembly.matchAll(/(?<![\w.])(?:0x[0-9a-fA-F]+|\d+)(?![\w.])/g)) {
    const value = BigInt(match[0]);
    if (value >= 1n << 32n || reverts.some(([from, to]) => match.index >= from && match.index < to)) continue;
    const written = (other: bigint) => (match[0].startsWith('0x') ? `0x${other.toString(16).padStart(match[0].length - 2, '0')}` : `${other}`);
    add(match.index, match.index + match[0].length, written(value + 1n));
    if (value > 0n) add(match.index, match.index + match[0].length, written(value - 1n));
  }
  return found.sort((a, b) => a.start - b.start || a.end - b.end);
}

const lineOf = (source: string, offset: number) => source.slice(0, offset).split('\n').length;

/** The lines a change touches, before and after it, each as one line of text. */
function shown(source: string, mutant: Mutant): [string, string] {
  const from = source.lastIndexOf('\n', mutant.start - 1) + 1;
  const to = source.indexOf('\n', mutant.end) === -1 ? source.length : source.indexOf('\n', mutant.end);
  const oneLine = (text: string) => text.replace(/\s+/g, ' ').trim();
  return [
    oneLine(source.slice(from, to)),
    oneLine(source.slice(from, mutant.start) + mutant.text + source.slice(mutant.end, to)),
  ];
}

function find(folder: string, name: string): string | undefined {
  for (const entry of readdirSync(folder, { withFileTypes: true })) {
    const path = join(folder, entry.name);
    if (entry.isDirectory()) {
      const inside = find(path, name);
      if (inside) return inside;
    } else if (entry.name === name) return path;
  }
  return undefined;
}

const args = process.argv.slice(2);
const flags = args.filter((arg) => arg.startsWith('--'));
const [contract, ...suites] = args.filter((arg) => !arg.startsWith('--'));
const listOnly = flags.includes('--list');
const unknown = flags.filter((flag) => !/^--(?:list|all|lines=\d+-\d+)$/.test(flag));
if (!contract || unknown.length > 0 || (suites.length === 0 && !listOnly)) {
  const header = readFileSync(fileURLToPath(import.meta.url), 'utf8').split('\n');
  const usage = header.slice(header.findIndex((line) => line.startsWith('// Usage:')), header.findIndex((line) => !line.startsWith('//')));
  console.error(usage.map((line) => line.replace(/^\/\/ ?/, '')).join('\n'));
  process.exit(2);
}
const range = flags.find((flag) => flag.startsWith('--lines='))?.slice(8).split('-').map(Number) ?? [1, Infinity];

const file = find(join(CONTRACTS, 'src'), `${contract}.sol`);
if (!file) {
  console.error(`no ${contract}.sol under src/`);
  process.exit(1);
}
const source = readFileSync(file, 'utf8');
const mutants = mutantsOf(source).filter((mutant) => {
  const line = lineOf(source, mutant.start);
  return line >= range[0] && line <= range[1];
});
const describe = (mutant: Mutant) => {
  const [before, after] = shown(source, mutant);
  return `line ${lineOf(source, mutant.start)}: ${before}\n${' '.repeat(`line ${lineOf(source, mutant.start)}`.length)}→ ${after}`;
};
if (listOnly) {
  for (const mutant of mutants) console.log(describe(mutant));
  console.log(`${mutants.length} changes`);
  process.exit(0);
}

// The tests sign through ../sdk and ../tools (vm.ffi), so the copy keeps that layout.
const work = mkdtempSync(join(tmpdir(), 'mutants-'));
const copy = join(work, 'contracts');
const remove = () => rmSync(work, { recursive: true, force: true });
process.on('exit', remove);
for (const signal of ['SIGINT', 'SIGTERM', 'SIGHUP'] as const) process.on(signal, () => process.exit(1));
cpSync(CONTRACTS, copy, {
  recursive: true,
  filter: (path) => !['out', 'cache', 'broadcast'].includes(relative(CONTRACTS, path)),
});
for (const sibling of ['sdk', 'tools']) symlinkSync(join(CONTRACTS, '..', sibling), join(work, sibling));

// Without the metadata, which holds a hash of the source, the same code is the same bytes.
const env = { ...process.env, FOUNDRY_BYTECODE_HASH: 'none', FOUNDRY_CBOR_METADATA: 'false' };
const forge = (...forgeArgs: string[]) => {
  const done = spawnSync('forge', forgeArgs, { cwd: copy, env, encoding: 'utf8', maxBuffer: 1 << 28, timeout: TIMEOUT * 1000, killSignal: 'SIGKILL' });
  return { ok: done.status === 0, timedOut: done.error !== undefined, output: `${done.stdout}${done.stderr}` };
};
const target = join(copy, relative(CONTRACTS, file));
const artifact = join(copy, 'out', basename(file), `${contract}.json`);
const bytecode = () => {
  const built = JSON.parse(readFileSync(artifact, 'utf8'));
  return `${built.bytecode.object}:${built.deployedBytecode.object}`;
};

const first = forge('build');
if (!first.ok || !existsSync(artifact)) {
  console.error(`the project does not build as it is:\n${first.output.slice(-2000)}`);
  process.exit(1);
}
const original = bytecode();
for (const suite of suites) {
  const run = forge('test', '--fail-fast', '--match-contract', suite);
  if (!run.ok || /No tests match/.test(run.output)) {
    console.error(`${suite} does not pass on the contract as it is:\n${run.output.slice(-2000)}`);
    process.exit(1);
  }
}

const count = { caught: 0, uncaught: 0, same: 0, broken: 0, timedOut: 0 };
const all = flags.includes('--all');
for (const mutant of mutants) {
  writeFileSync(target, source.slice(0, mutant.start) + mutant.text + source.slice(mutant.end));
  let outcome = 'UNCAUGHT';
  if (!forge('build').ok) outcome = 'does not build';
  else if (bytecode() === original) outcome = 'same code';
  else {
    for (const suite of suites) {
      const run = forge('test', '--fail-fast', '--match-contract', suite);
      if (run.timedOut) outcome = `caught: ${suite} ran past ${TIMEOUT} s`;
      else if (!run.ok) outcome = `caught by ${suite}`;
      if (outcome !== 'UNCAUGHT') break;
    }
  }
  if (outcome === 'UNCAUGHT') count.uncaught++;
  else if (outcome === 'same code') count.same++;
  else if (outcome === 'does not build') count.broken++;
  else count.caught++;
  if (outcome.includes('ran past')) count.timedOut++;
  if (all || outcome === 'UNCAUGHT' || outcome.includes('ran past')) console.log(`${outcome} ${describe(mutant)}`);
}
writeFileSync(target, source);
const tested = count.caught + count.uncaught;
console.log(
  `${contract}: ${count.caught} of ${tested} changes caught, ${count.uncaught} UNCAUGHT` +
    ` (${count.timedOut} of the caught by running out of time);` +
    ` ${count.same} more compile to the same code and ${count.broken} do not build`,
);
process.exit(count.uncaught === 0 ? 0 : 1);
