// Generates the SLH-DSA verifiers in src/verifiers. Each verifier is one assembly block with fixed memory and every
// tree level and WOTS+ step written out, because the SHA-256 precompile is the only work that has to happen. A
// verification calls the precompile a few hundred to a few thousand times (100 gas for the call, 108 for a 102- or
// 118-byte input); a Yul loop adds its counter, its bound check and two jumps to every hash, and masking and
// re-addressing values that the next hash only reads in part adds more. Written out, a level costs its hash and
// little else.
//
//   node scripts/gen-verifiers.mts           writes both verifiers and formats them with forge fmt
//   node scripts/gen-verifiers.mts --check   fails if the committed verifiers differ from what it generates
//
// Edit this file, not the generated ones.

import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const contracts = join(dirname(fileURLToPath(import.meta.url)), "..");

interface ParamSet {
  contract: string;
  scheme: string;
  standard: string;
  notice: string[];
  /** Where the parameters are defined, and what else the @dev block must say. */
  table: string;
  note: string[];
  h: number;
  d: number;
  hp: number;
  a: number;
  k: number;
  lgw: number;
}

const SETS: ParamSet[] = [
  {
    contract: "SlhDsaSha2_128sVerifier",
    scheme: "SLH-DSA-SHA2-128s",
    standard: "NIST FIPS 205",
    notice: [
      "Verifies pure-mode SLH-DSA signatures with an empty context string over a 32-byte message,",
      "i.e. FIPS 205 Algorithm 24 with M' = 0x00 || 0x00 || message. Signatures produced by any FIPS 205",
      "implementation (for example noble-post-quantum `slh_dsa_sha2_128s.sign(message, sk)`) verify here.",
    ],
    table: "FIPS 205, Table 2",
    note: [],
    h: 63,
    d: 7,
    hp: 9,
    a: 12,
    k: 14,
    lgw: 4,
  },
  {
    contract: "SlhDsaSha2_128_24Verifier",
    scheme: "SLH-DSA-SHA2-128-24",
    standard: "NIST SP 800-230, initial public draft of April 2026",
    notice: [
      "Verifies pure-mode SLH-DSA signatures with an empty context string over a 32-byte message, i.e. FIPS 205",
      "Algorithm 24 with M' = 0x00 || 0x00 || message, for the limited-signature parameter set",
      "SLH-DSA-SHA2-128-24. A key must never sign more than 2^24 messages: ample for a vault root that signs",
      "budget changes, freezes and migrations, wrong for anything that signs per payment.",
    ],
    table: "SP 800-230, Table 1",
    note: ["The parameter set is a draft and may change before NIST finalises SP 800-230."],
    h: 22,
    d: 1,
    hp: 22,
    a: 24,
    k: 6,
    lgw: 2,
  },
];

const N = 16;
const hex = (v: number | bigint) => "0x" + BigInt(v).toString(16);
const ones = (bits: number) => (1n << BigInt(bits)) - 1n;

// Memory. Both buffers start with PK.seed || 0^48, one SHA-256 block.
//   0x000  F and H: PK.seed | 0^48 | ADRSc at 0x40..0x56 | first n-byte input at 0x56 | second at 0x66
//   0x0e0  where T_k and the last H of each XMSS tree leave their output (the next message to sign or the root)
//   0x100  T_k and T_len: PK.seed | 0^48 | ADRSc at 0x140..0x156 | the values from 0x156, 16 bytes apart
//   0x5c0  PK.seed || PK.root, for the final comparison
// ADRSc is written with one mstore at 0x36 (0x136): the word's 10 leading zero bytes land on the zero padding, so
// the inputs after it are never touched. Every input is read only up to its length, so a 32-byte mstore or hash
// output whose second half spills past the input needs no mask.
const F_LEN = 0x66;
const H_LEN = 0x76;
const OUT = "0xe0";
const T_VALUES = 0x156;
const PK_SLOT = "0x5c0";

const call = (src: string, len: string | number, out: string) =>
  `ok := and(ok, staticcall(gas(), 0x02, ${src}, ${typeof len === "number" ? hex(len) : len}, ${out}, 0x20))`;

/// One Merkle climb, written out: the leaf hash, then `levels` levels. `bitsOf` holds the leaf's index in its tree,
/// `indexOf` the index whose shifts give the ADRS tree index, `base` the ADRS with type and key pair, `authAt(j)` the
/// calldata of the j-th authentication node. Each hash leaves its output where the next level reads it: at 0x56 when
/// it is a left child, at 0x66 when it is a right one, and the sibling goes in the other half. A sibling for the
/// left half is written as a word ending at 0x66, which zeroes the tail of ADRSc; the ADRSc of the next level is
/// written right after. When `indexOf` is `bitsOf`, the index has `levels` bits and the top's tree index is 0.
function climb(
  levels: number,
  leaf: { src: string; len: string | number },
  bitsOf: string,
  indexOf: string,
  base: string,
  authAt: (j: number) => string,
  rootOut: string,
): string[] {
  const L: string[] = [];
  for (let j = 0; j < levels; j++) {
    const [src, len] = j === 0 ? [leaf.src, leaf.len] : ["0x00", H_LEN];
    const auth = `calldataload(${authAt(j)})`;
    L.push(
      `switch and(${bitsOf}, ${hex(1n << BigInt(j))})`,
      `case 0 {`,
      call(src, len, "0x56"),
      `mstore(0x66, ${auth})`,
      `}`,
      `default {`,
      call(src, len, "0x66"),
      `mstore(0x46, shr(128, ${auth}))`,
      `}`,
      j + 1 === levels && indexOf === bitsOf
        ? `mstore(0x36, or(${base}, ${hex(BigInt(j + 1) << 32n)}))`
        : `mstore(0x36, or(${base}, or(${hex(BigInt(j + 1) << 32n)}, shr(${j + 1}, ${indexOf}))))`,
    );
  }
  L.push(call("0x00", H_LEN, rootOut));
  return L;
}

/// Chain r of a group, written out: its chain address is cb + r, its start in calldata at qq + 16r, its end goes to
/// sb + 16r, and its digit is the r-th from the top of x. The ADRSc of the key pair is in place; a chain sets its
/// chain address and each step its hash address, one byte each, since both stay below 256. Each step runs from the
/// chain's digit to w - 2 (FIPS 205, Algorithm 5); the last leaves the chain's end where T_len reads it.
function chain(r: number, p: ParamSet): string[] {
  const w = 2 ** p.lgw;
  const last = w - 2;
  const at = (v: string, k: number) => (k === 0 ? v : `add(${v}, ${hex(k)})`);
  const start = `calldataload(${at("qq", 16 * r)})`;
  const slot = at("sb", 16 * r);
  const digit = `and(shr(${256 - p.lgw * (r + 1)}, x), ${w - 1})`;
  const steps = (from: number) =>
    Array.from({ length: last - from + 1 }, (_, k) => [`mstore8(0x55, ${from + k})`, call("0x00", F_LEN, from + k === last ? slot : "0x56")]).flat();
  const L = [`mstore8(0x51, ${at("cb", r)})`];
  if (w <= 4) {
    // The digit selects one of four straight runs, each loading the chain's start itself.
    L.push(`switch ${digit}`);
    for (let d = 0; d <= last; d++) L.push(`case ${d} {`, `mstore(0x56, ${start})`, ...steps(d), `}`);
    L.push(`default {`, `mstore(${slot}, ${start})`, `}`);
    return L;
  }
  // w = 16: a switch on the digit's high two bits, then one on its low two, so that each of the 16 runs is reached
  // after two short switches rather than four nested ones or sixteen cases in a row.
  L.push(`let d := ${digit}`, `mstore(0x56, ${start})`, `switch shr(2, d)`);
  for (let hi = 0; hi < 4; hi++) {
    L.push(hi < 3 ? `case ${hi} {` : `default {`, `switch and(d, 3)`);
    for (let lo = 0; lo < 4; lo++) {
      const d = 4 * hi + lo;
      L.push(lo < 3 ? `case ${lo} {` : `default {`, ...(d <= last ? steps(d) : [`mstore(${slot}, mload(0x56))`]), `}`);
    }
    L.push(`}`);
  }
  return [`{`, ...L, `}`];
}

/// WOTS+ public key from a signature (FIPS 205, Algorithm 8) over the n-byte message in the high half of `v`, with
/// `q` the signature's calldata and `wb` the ADRSc of its key pair (type WOTS_HASH). Chain ends go to the T buffer.
/// The checksum is fixed by the message, so it is computed first, as a sum over all digits at once, and appended
/// under the message's 128 bits: every chain then reads its digit from the same word in the same way. The chains
/// run in groups of `group`, written out, so that each written-out chain also serves message chains: a checksum
/// chain alone would never see most digits (its first digit cannot reach w - 1), and testing could not reach them.
function wots(p: ParamSet, group: number): string[] {
  const w = 2 ** p.lgw;
  const len1 = (8 * N) / p.lgw;
  const len2 = Math.floor(Math.log2(len1 * (w - 1)) / p.lgw) + 1;
  const len = len1 + len2;
  if (len % group !== 0) throw new Error(`${len} chains do not split into groups of ${group}`);
  const lanes = (pattern: string) => "0x" + pattern.repeat(32 / pattern.length);
  const L: string[] = [`let c := shr(128, v)`];
  if (p.lgw === 2) {
    L.push(
      `c := add(and(c, ${lanes("3")}), and(shr(2, c), ${lanes("3")}))`,
      `c := and(add(c, shr(4, c)), ${lanes("0f")})`,
      `c := sub(${len1 * (w - 1)}, and(shr(120, mul(c, ${lanes("01")})), 0xff))`,
    );
  } else if (p.lgw === 4) {
    L.push(
      `c := add(and(c, ${lanes("0f")}), and(shr(4, c), ${lanes("0f")}))`,
      `c := add(and(c, ${lanes("00ff")}), and(shr(8, c), ${lanes("00ff")}))`,
      `c := sub(${len1 * (w - 1)}, and(shr(112, mul(c, ${lanes("0001")})), 0xffff))`,
    );
  } else {
    throw new Error("lg_w must be 2 or 4");
  }
  // base_2b(toByte(csum << shift, ...), lg_w, len2) reads csum's own len2 * lg_w bits (FIPS 205, Algorithm 7).
  L.push(
    `let x := or(and(v, not(${hex(ones(128))})), shl(${128 - len2 * p.lgw}, c)) // message digits, then checksum digits`,
    `let qq := q`,
    `let sb := ${hex(T_VALUES)}`,
    `mstore(0x36, wb) // the key pair's WOTS_HASH address, chain 0, hash 0`,
    `for { let cb := 0 } lt(cb, ${len}) { cb := add(cb, ${group}) } {`,
  );
  for (let r = 0; r < group; r++) L.push(...chain(r, p));
  L.push(
    `x := shl(${p.lgw * group}, x)`,
    `qq := add(qq, ${hex(16 * group)})`,
    `sb := add(sb, ${hex(16 * group)})`,
    `}`,
  );
  return L;
}

/// `twin` writes the test twin instead: the same assembly, except that it can replace the message that layer 0's
/// WOTS+ key signs, and that it returns the root it computes. test/GeneratedVerifiers.t.sol checks it against the
/// loop-based verifiers this project shipped before, root for root, on random signatures and chosen messages.
function verifier(p: ParamSet, twin: boolean): string {
  const w = 2 ** p.lgw;
  const len1 = (8 * N) / p.lgw;
  const len2 = Math.floor(Math.log2(len1 * (w - 1)) / p.lgw) + 1;
  const len = len1 + len2;
  const forsTreeBytes = (1 + p.a) * N;
  const htOffset = N + p.k * forsTreeBytes;
  const xmssBytes = (len + p.hp) * N;
  const sigBytes = htOffset + p.d * xmssBytes;
  const mdBytes = Math.ceil((p.k * p.a) / 8);
  const treeBits = p.h - p.hp;
  const treeBytes = Math.ceil(treeBits / 8);
  const leafBytes = Math.ceil(p.hp / 8);
  const m = mdBytes + treeBytes + leafBytes;
  if (m > 32) throw new Error("H_msg needs more than one MGF1 block");
  if (T_VALUES + len * N + 16 > 0x5c0 || T_VALUES + p.k * N + 16 > 0x5c0) throw new Error("T buffer too long");
  const leafShift = 256 - 8 * m;
  const treeShift = leafShift + 8 * leafBytes;

  const B: string[] = [];
  B.push(
    `let s := sig.offset`,
    `// H_msg (FIPS 205, Section 11.2.1): MGF1-SHA-256(R || PK.seed || SHA-256(R || PK.seed || PK.root || M'), m).`,
    `mstore(0x00, calldataload(s)) // R`,
    `mstore(0x10, calldataload(pk.offset)) // PK.seed || PK.root`,
    `mstore(0x30, 0) // M' starts with toByte(0, 1) || toByte(0, 1): no context`,
    `mstore(0x32, message)`,
    `let ok := staticcall(gas(), 0x02, 0x00, 0x52, 0x20, 0x20) // every hash after this one ANDs its success in`,
    `mstore(0x40, 0) // MGF1 counter 0: m = ${m} bytes fit one block`,
    call("0x00", 0x44, "0x00"),
    `let leaf := and(shr(${leafShift}, mload(0x00)), ${hex(ones(p.hp))}) // idx_leaf`,
  );
  if (p.d > 1) B.push(`let tree := and(shr(${treeShift}, mload(0x00)), ${hex(ones(treeBits))}) // idx_tree`);
  B.push(
    `{`,
    `let digest := mload(0x00)`,
    `mstore(${PK_SLOT}, calldataload(pk.offset))`,
    `mstore(0x00, and(calldataload(pk.offset), not(${hex(ones(128))}))) // PK.seed || 0^16`,
    `mstore(0x20, 0)`,
    `mstore(0x100, mload(0x00))`,
    `mstore(0x120, 0)`,
  );
  const keyPair = p.d > 1 ? `or(shl(104, tree), shl(64, leaf))` : `shl(64, leaf)`;
  // FORS (FIPS 205, Algorithm 17): k trees, each indexed by a bits of md, most significant first.
  B.push(
    `{`,
    `let base := or(${keyPair}, ${hex(3n << 96n)}) // FORS_TREE on layer 0, key pair idx_leaf`,
    `let t := 0`,
    `for {} lt(t, ${p.k}) { t := add(t, 1) } {`,
    `let idx := and(shr(sub(${256 - p.a}, mul(${p.a}, t)), digest), ${hex(ones(p.a))})`,
    `let ti := or(shl(${p.a}, t), idx) // t * 2^a + idx`,
    `let p := add(s, add(0x10, mul(t, ${hex(forsTreeBytes)})))`,
    `mstore(0x56, calldataload(p)) // the revealed secret`,
    `mstore(0x36, or(base, ti)) // height 0`,
    ...climb(p.a, { src: "0x00", len: F_LEN }, "idx", "ti", "base", (j) => `add(p, ${hex(16 + 16 * j)})`, `add(${hex(T_VALUES)}, shl(4, t))`),
    `}`,
    `mstore(0x136, or(${keyPair}, ${hex(4n << 96n)})) // FORS_ROOTS`,
    `// T_k over the roots the loop wrote, as many as it ran: t ends at k.`,
    call("0x100", `add(${hex(T_VALUES - 0x100)}, shl(4, t))`, OUT),
    ...(twin ? [`if inject { mstore(${OUT}, forced) }`] : []),
    `}`,
    `}`,
  );
  // Hypertree (FIPS 205, Algorithms 8, 11 and 13): each layer's WOTS+ key signs the message from below, its XMSS tree
  // climbs to the root that the next layer signs.
  const layer = (layerExpr: string, treeExpr: string) => [
    `let q := add(s, ${layerExpr === "0" ? hex(htOffset) : `add(${hex(htOffset)}, mul(layer, ${hex(xmssBytes)}))`})`,
    `{`,
    `let v := mload(${OUT}) // the message this layer signs`,
    `let wb := ${layerExpr === "0" ? keyPair : `or(shl(168, layer), ${keyPair})`} // WOTS_HASH, key pair idx_leaf`,
    ...wots(p, p.lgw === 2 ? 17 : 5),
    `mstore(0x136, or(wb, ${hex(1n << 96n)})) // WOTS_PK`,
    `}`,
    `let xp := add(q, ${hex(len * N)})`,
    `let xbase := ${layerExpr === "0" ? hex(2n << 96n) : `or(shl(168, layer), or(shl(104, ${treeExpr}), ${hex(2n << 96n)}))`} // TREE, key pair 0`,
    ...climb(p.hp, { src: "0x100", len: T_VALUES - 0x100 + len * N }, "leaf", "leaf", "xbase", (j) => (j === 0 ? "xp" : `add(xp, ${hex(16 * j)})`), OUT),
  ];
  if (p.d === 1) {
    B.push(`{`, ...layer("0", "0"), `}`);
  } else {
    B.push(
      `for { let layer := 0 } lt(layer, ${p.d}) { layer := add(layer, 1) } {`,
      ...layer("layer", "tree"),
      `leaf := and(tree, ${hex(ones(p.hp))})`,
      `tree := shr(${p.hp}, tree)`,
      `}`,
    );
  }
  B.push(
    `// Where 0x02 is not a precompile, a call reaches an account without code: it succeeds, returns nothing and`,
    `// leaves every output as it was. So the last hash must have returned its word.`,
    `ok := and(ok, eq(returndatasize(), 0x20))`,
    `if iszero(ok) { revert(0x00, 0x00) } // a failed hash leaves its input in place: never decide on it`,
    twin
      ? `mstore(0x00, and(mload(${OUT}), not(${hex(ones(128))})))`
      : `mstore(0x00, eq(shr(128, mload(${OUT})), and(mload(${PK_SLOT}), ${hex(ones(128))})))`,
    `return(0x00, 0x20)`,
  );

  const indent = (lines: string[], base: number) => {
    let depth = base;
    return lines.map((line) => {
      if (line.startsWith("}")) depth--;
      const out = "    ".repeat(depth) + line;
      if (line.endsWith("{")) depth++;
      return out;
    });
  };

  const dev = [
    `Parameters (${p.table}): n = 16, h = ${p.h}, d = ${p.d}, h' = ${p.hp}, a = ${p.a}, k = ${p.k}, lg_w = ${p.lgw} (w = ${w}),`,
    `m = ${m}, so len1 = ${len1}, len2 = ${len2} and len = ${len}.`,
    `  signature  = R (16) || SIG_FORS (k * (1 + a) * n = ${p.k * forsTreeBytes}) || SIG_HT (d * (len + h') * n = ${p.d * xmssBytes})`,
    `               = ${sigBytes} bytes`,
    `  public key = PK.seed (16) || PK.root (16) = 32 bytes`,
    `Category-1 SHA2 instantiation (FIPS 205, Section 11.2.1):`,
    `  F, H, T_l = Trunc_16(SHA-256(PK.seed || 0^48 || ADRSc || M))`,
    `  H_msg     = MGF1-SHA-256(R || PK.seed || SHA-256(R || PK.seed || PK.root || M'), ${m})`,
    `ADRSc is the 22-byte compressed address ADRS[3] || ADRS[8:16] || ADRS[19] || ADRS[20:32], kept as a 176-bit`,
    `word: layer(8) | tree(64) | type(8) | keypair(32) | chain-or-height(32) | hash-or-index(32).`,
    `One assembly block does all the work, with every tree level and WOTS+ step written out (see`,
    `scripts/gen-verifiers.mts for the memory layout). A failed SHA-256 call makes it revert, and so does a chain`,
    `whose address 0x02 holds no SHA-256 precompile.`,
    ...p.note,
  ].join("\n///      ");
  const body = `${indent(B, 3).join("\n")}`;
  if (twin) {
    return `// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.28;

// Generated by scripts/gen-verifiers.mts: edit the generator, not this file.

/// @title Test twin of ${p.contract}
/// @notice The verifier's assembly, returning the root it computes instead of comparing it with PK.root. With
///         \`inject\`, the message that layer 0's WOTS+ key signs is \`forced\` instead of the FORS public key, so
///         that tests can choose WOTS+ digits that no signature reaches.
/// @dev ${dev}
contract ${p.contract.replace("Verifier", "Twin")} {
    uint256 private constant PK_BYTES = 32;
    uint256 private constant SIG_BYTES = ${sigBytes};

    function rootOf(bytes calldata pk, bytes32 message, bytes calldata sig, bool inject, bytes32 forced)
        external
        view
        returns (bytes32)
    {
        require(pk.length == PK_BYTES && sig.length == SIG_BYTES);
        assembly {
${body}
        }
    }
}
`;
  }
  return `// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.28;

// Generated by scripts/gen-verifiers.mts: edit the generator, not this file.

import {IPQVerifier} from "../interfaces/IPQVerifier.sol";

/// @title ${p.scheme} verifier (${p.standard})
/// @notice ${p.notice.join("\n///         ")}
/// @dev ${dev}
contract ${p.contract} is IPQVerifier {
    uint256 private constant PK_BYTES = 32;
    uint256 private constant SIG_BYTES = ${sigBytes};

    /// @inheritdoc IPQVerifier
    function scheme() external pure returns (bytes32) {
        return keccak256("${p.scheme}");
    }

    /// @inheritdoc IPQVerifier
    function verify(bytes calldata pk, bytes32 message, bytes calldata sig) external view returns (bool) {
        if (pk.length != PK_BYTES || sig.length != SIG_BYTES) return false;
        assembly {
${body}
        }
    }
}
`;
}

/** Every file the generator writes, by its path under contracts/. */
const outputs = () =>
  SETS.flatMap((p) => [
    { path: join("src", "verifiers", `${p.contract}.sol`), text: verifier(p, false) },
    { path: join("test", "reference", `${p.contract.replace("Verifier", "Twin")}.sol`), text: verifier(p, true) },
  ]);

function generate(root: string): string[] {
  const files = outputs().map(({ path, text }) => {
    const file = join(root, path);
    mkdirSync(dirname(file), { recursive: true });
    writeFileSync(file, text);
    return file;
  });
  execFileSync("forge", ["fmt", ...files], { cwd: contracts, stdio: "inherit" });
  return files;
}

if (process.argv.includes("--check")) {
  const tmp = mkdtempSync(join(tmpdir(), "verifiers-"));
  try {
    let stale = false;
    for (const file of generate(tmp)) {
      const path = file.slice(tmp.length + 1);
      if (readFileSync(file, "utf8") !== readFileSync(join(contracts, path), "utf8")) {
        console.error(`${path} differs from what scripts/gen-verifiers.mts generates`);
        stale = true;
      }
    }
    if (stale) process.exit(1);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
} else {
  for (const file of generate(contracts)) console.log(`wrote ${file}`);
}
