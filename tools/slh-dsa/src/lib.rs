//! NIST FIPS 205 SLH-DSA with the SHA2 instantiation for security category 1 (FIPS 205, Section 11.2.1).
//!
//! Two parameter sets share the same algorithms:
//! - SLH-DSA-SHA2-128s from FIPS 205, Table 2;
//! - SLH-DSA-SHA2-128-24 from NIST SP 800-230 (initial public draft, April 2026), which limits a key to 2^24
//!   signatures in exchange for a 3,856-byte signature and a much cheaper verification.
//!
//! Signing builds every Merkle tree it needs from scratch, in parallel. With SLH-DSA-SHA2-128-24 that is about
//! 1.2 billion SHA-256 compressions for a key and 1.5 billion for a signature, so use a release build.
//! The 128s path is checked byte for byte against noble-post-quantum by `sdk/scripts/gen-fixtures-128-24.ts`.

use rayon::prelude::*;
use sha2::{Digest, Sha256};

/// Security parameter n in bytes (category 1).
pub const N: usize = 16;
pub type Node = [u8; N];

#[derive(Clone, Copy, Debug)]
pub struct Params {
    pub name: &'static str,
    /// Total tree height h.
    pub h: usize,
    /// Hypertree layers d.
    pub d: usize,
    /// XMSS tree height h' = h / d.
    pub hp: usize,
    /// FORS tree height a.
    pub a: usize,
    /// Number of FORS trees k.
    pub k: usize,
    /// lg_w: bits per Winternitz digit.
    pub lgw: usize,
    /// Message digest length m in bytes.
    pub m: usize,
}

pub const SHA2_128S: Params = Params {
    name: "SLH-DSA-SHA2-128s",
    h: 63,
    d: 7,
    hp: 9,
    a: 12,
    k: 14,
    lgw: 4,
    m: 30,
};
pub const SHA2_128_24: Params = Params {
    name: "SLH-DSA-SHA2-128-24",
    h: 22,
    d: 1,
    hp: 22,
    a: 24,
    k: 6,
    lgw: 2,
    m: 21,
};

impl Params {
    pub fn by_name(name: &str) -> Option<Params> {
        match name {
            "sha2-128s" | "SLH-DSA-SHA2-128s" => Some(SHA2_128S),
            "sha2-128-24" | "SLH-DSA-SHA2-128-24" => Some(SHA2_128_24),
            _ => None,
        }
    }
    pub fn w(&self) -> u32 {
        1 << self.lgw
    }
    /// len1 = ceil(8n / lg_w) (FIPS 205, Equation 5.1).
    pub fn len1(&self) -> usize {
        (8 * N).div_ceil(self.lgw)
    }
    /// len2 = floor(log2(len1 * (w - 1)) / lg_w) + 1 (FIPS 205, Equation 5.2).
    pub fn len2(&self) -> usize {
        let x = self.len1() as u64 * (self.w() as u64 - 1);
        let log2 = 63 - x.leading_zeros() as usize;
        log2 / self.lgw + 1
    }
    pub fn wots_len(&self) -> usize {
        self.len1() + self.len2()
    }
    pub fn fors_sig_bytes(&self) -> usize {
        self.k * (1 + self.a) * N
    }
    pub fn ht_sig_bytes(&self) -> usize {
        self.d * (self.wots_len() + self.hp) * N
    }
    pub fn sig_bytes(&self) -> usize {
        N + self.fors_sig_bytes() + self.ht_sig_bytes()
    }
    fn md_bytes(&self) -> usize {
        (self.k * self.a).div_ceil(8)
    }
    fn tree_bytes(&self) -> usize {
        (self.h - self.hp).div_ceil(8)
    }
    fn leaf_bytes(&self) -> usize {
        self.h.div_ceil(8 * self.d)
    }
}

// ----- addresses (FIPS 205, Section 4.2) ----------------------------------------------------------------------

const WOTS_HASH: u32 = 0;
const WOTS_PK: u32 = 1;
const TREE: u32 = 2;
const FORS_TREE: u32 = 3;
const FORS_ROOTS: u32 = 4;
const WOTS_PRF: u32 = 5;
const FORS_PRF: u32 = 6;

/// ADRS with its last three words named after their roles: key pair, chain or tree height, hash or tree index.
#[derive(Clone, Copy, Default)]
struct Adrs {
    layer: u32,
    tree: u64,
    kind: u32,
    keypair: u32,
    height: u32,
    index: u32,
}

impl Adrs {
    fn set_type_and_clear(&mut self, kind: u32) {
        self.kind = kind;
        self.keypair = 0;
        self.height = 0;
        self.index = 0;
    }

    /// ADRSc = ADRS[3] || ADRS[8:16] || ADRS[19] || ADRS[20:32] (FIPS 205, Section 11.2).
    fn compressed(&self) -> [u8; 22] {
        let mut c = [0u8; 22];
        c[0] = self.layer as u8;
        c[1..9].copy_from_slice(&self.tree.to_be_bytes());
        c[9] = self.kind as u8;
        c[10..14].copy_from_slice(&self.keypair.to_be_bytes());
        c[14..18].copy_from_slice(&self.height.to_be_bytes());
        c[18..22].copy_from_slice(&self.index.to_be_bytes());
        c
    }
}

// ----- tweakable hashes -----------------------------------------------------------------------------------------

const SHA256_IV: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

/// SHA-256 state after the 64-byte block PK.seed || 0^48 that prefixes PRF, F, H and T_l. Hashing goes
/// straight to the compression function: F, PRF and H then cost one compression each.
struct Ctx {
    state: [u32; 8],
}

impl Ctx {
    fn new(pk_seed: &Node) -> Ctx {
        let mut block = [0u8; 64];
        block[..N].copy_from_slice(pk_seed);
        let mut state = SHA256_IV;
        compress(&mut state, &block);
        Ctx { state }
    }

    /// Trunc_n(SHA-256(PK.seed || 0^48 || ADRSc || parts...)): PRF, F, H and T_l alike.
    fn thash(&self, adrs: &Adrs, parts: &[&[u8]]) -> Node {
        let body = 22 + parts.iter().map(|p| p.len()).sum::<usize>();
        let bit_len = ((64 + body) as u64 * 8).to_be_bytes();
        let mut state = self.state;
        if body <= 55 {
            // ADRSc, the parts, 0x80 and the 8-byte length fit one block.
            let mut block = [0u8; 64];
            block[..22].copy_from_slice(&adrs.compressed());
            let mut pos = 22;
            for part in parts {
                block[pos..pos + part.len()].copy_from_slice(part);
                pos += part.len();
            }
            block[pos] = 0x80;
            block[56..].copy_from_slice(&bit_len);
            compress(&mut state, &block);
        } else {
            let mut buf = Vec::with_capacity((body + 9).div_ceil(64) * 64);
            buf.extend_from_slice(&adrs.compressed());
            for part in parts {
                buf.extend_from_slice(part);
            }
            buf.push(0x80);
            buf.resize(buf.len().div_ceil(64) * 64, 0);
            if buf.len() - body < 9 {
                buf.resize(buf.len() + 64, 0);
            }
            let end = buf.len();
            buf[end - 8..].copy_from_slice(&bit_len);
            for block in buf.chunks_exact(64) {
                compress(&mut state, block.try_into().unwrap());
            }
        }
        let mut out = [0u8; N];
        for (i, word) in state.iter().take(N / 4).enumerate() {
            out[4 * i..4 * i + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }
}

fn compress(state: &mut [u32; 8], block: &[u8; 64]) {
    sha2::compress256(
        state,
        std::slice::from_ref(sha2::digest::generic_array::GenericArray::from_slice(block)),
    );
}

fn trunc(digest: &[u8]) -> Node {
    let mut node = [0u8; N];
    node.copy_from_slice(&digest[..N]);
    node
}

fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for (i, b) in key.iter().enumerate() {
        ipad[i] ^= b;
        opad[i] ^= b;
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    for part in parts {
        inner.update(part);
    }
    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner.finalize());
    outer.finalize().into()
}

fn mgf1_sha256(seed: &[u8], len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len + 32);
    let mut counter: u32 = 0;
    while out.len() < len {
        let mut h = Sha256::new();
        h.update(seed);
        h.update(counter.to_be_bytes());
        out.extend_from_slice(&h.finalize());
        counter += 1;
    }
    out.truncate(len);
    out
}

/// H_msg(R, PK.seed, PK.root, M) = MGF1-SHA-256(R || PK.seed || SHA-256(R || PK.seed || PK.root || M), m).
fn h_msg(p: &Params, r: &Node, pk_seed: &Node, pk_root: &Node, msg: &[u8]) -> Vec<u8> {
    let mut h = Sha256::new();
    h.update(r);
    h.update(pk_seed);
    h.update(pk_root);
    h.update(msg);
    let mut seed = Vec::with_capacity(2 * N + 32);
    seed.extend_from_slice(r);
    seed.extend_from_slice(pk_seed);
    seed.extend_from_slice(&h.finalize());
    mgf1_sha256(&seed, p.m)
}

/// base_2b (FIPS 205, Algorithm 4): `out_len` integers of `b` bits each, most significant first.
fn base_2b(x: &[u8], b: usize, out_len: usize) -> Vec<u32> {
    let mut out = Vec::with_capacity(out_len);
    let (mut i, mut bits, mut total) = (0usize, 0usize, 0u64);
    for _ in 0..out_len {
        while bits < b {
            total = (total << 8) | x[i] as u64;
            i += 1;
            bits += 8;
        }
        bits -= b;
        out.push(((total >> bits) & ((1u64 << b) - 1)) as u32);
        total &= (1u64 << bits) - 1;
    }
    out
}

fn to_int(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0u64, |acc, &b| (acc << 8) | b as u64)
}

fn node_at(bytes: &[u8], i: usize) -> Node {
    trunc(&bytes[i * N..(i + 1) * N])
}

// ----- WOTS+ (FIPS 205, Section 5) ---------------------------------------------------------------------------

fn chain(ctx: &Ctx, x: Node, start: u32, steps: u32, adrs: &mut Adrs) -> Node {
    let mut tmp = x;
    for j in start..start + steps {
        adrs.index = j;
        tmp = ctx.thash(adrs, &[&tmp]);
    }
    tmp
}

/// The message digits followed by the checksum digits (FIPS 205, Algorithms 7 and 8).
fn wots_digits(p: &Params, msg: &Node) -> Vec<u32> {
    let mut digits = base_2b(msg, p.lgw, p.len1());
    let mut csum: u32 = digits.iter().map(|&v| p.w() - 1 - v).sum();
    csum <<= (8 - (p.len2() * p.lgw) % 8) % 8;
    let csum_len = (p.len2() * p.lgw).div_ceil(8);
    digits.extend(base_2b(
        &csum.to_be_bytes()[4 - csum_len..],
        p.lgw,
        p.len2(),
    ));
    digits
}

fn wots_sk(ctx: &Ctx, sk_seed: &Node, adrs: &Adrs, chain_index: u32) -> Node {
    let mut sk_adrs = *adrs;
    sk_adrs.set_type_and_clear(WOTS_PRF);
    sk_adrs.keypair = adrs.keypair;
    sk_adrs.height = chain_index;
    ctx.thash(&sk_adrs, &[sk_seed])
}

fn wots_compress(ctx: &Ctx, adrs: &Adrs, ends: &[u8]) -> Node {
    let mut pk_adrs = *adrs;
    pk_adrs.set_type_and_clear(WOTS_PK);
    pk_adrs.keypair = adrs.keypair;
    ctx.thash(&pk_adrs, &[ends])
}

/// wots_pkGen (Algorithm 6). `adrs` has type WOTS_HASH and its key pair set.
fn wots_pk_gen(p: &Params, ctx: &Ctx, sk_seed: &Node, adrs: &Adrs) -> Node {
    let mut ends = Vec::with_capacity(p.wots_len() * N);
    let mut a = *adrs;
    for i in 0..p.wots_len() as u32 {
        let sk = wots_sk(ctx, sk_seed, adrs, i);
        a.height = i;
        ends.extend_from_slice(&chain(ctx, sk, 0, p.w() - 1, &mut a));
    }
    wots_compress(ctx, adrs, &ends)
}

/// wots_sign (Algorithm 7).
fn wots_sign(p: &Params, ctx: &Ctx, msg: &Node, sk_seed: &Node, adrs: &Adrs) -> Vec<u8> {
    let mut sig = Vec::with_capacity(p.wots_len() * N);
    let mut a = *adrs;
    for (i, &digit) in wots_digits(p, msg).iter().enumerate() {
        let sk = wots_sk(ctx, sk_seed, adrs, i as u32);
        a.height = i as u32;
        sig.extend_from_slice(&chain(ctx, sk, 0, digit, &mut a));
    }
    sig
}

/// wots_pkFromSig (Algorithm 8).
fn wots_pk_from_sig(p: &Params, ctx: &Ctx, sig: &[u8], msg: &Node, adrs: &Adrs) -> Node {
    let mut ends = Vec::with_capacity(p.wots_len() * N);
    let mut a = *adrs;
    for (i, &digit) in wots_digits(p, msg).iter().enumerate() {
        a.height = i as u32;
        ends.extend_from_slice(&chain(
            ctx,
            node_at(sig, i),
            digit,
            p.w() - 1 - digit,
            &mut a,
        ));
    }
    wots_compress(ctx, adrs, &ends)
}

// ----- Merkle trees ----------------------------------------------------------------------------------------------

/// Height of the subtrees one task builds on its own.
const TASK_HEIGHT: usize = 12;

/// Root of the tree over leaves `leaf(offset + i)`, i < 2^height, and the authentication path of leaf
/// `offset + target` when a target is given. `node(z, i, left, right)` makes the node at height z whose global
/// index is i, so a FORS tree starting at leaf i * 2^a gets the indices FIPS 205 Algorithm 15 uses.
fn merkle<L, H>(
    height: usize,
    offset: u64,
    target: Option<u64>,
    leaf: &L,
    node: &H,
) -> (Node, Vec<Node>)
where
    L: Fn(u64) -> Node + Sync,
    H: Fn(u32, u64, &Node, &Node) -> Node + Sync,
{
    if height <= TASK_HEIGHT {
        let level: Vec<Node> = (0..1u64 << height).map(|i| leaf(offset + i)).collect();
        return reduce(level, 0, height, offset, target, node, false);
    }
    let top = height - TASK_HEIGHT;
    let subtrees: Vec<(Node, Vec<Node>)> = (0..1u64 << top)
        .into_par_iter()
        .map(|s| {
            let sub_target = target
                .filter(|t| t >> TASK_HEIGHT == s)
                .map(|t| t & ((1 << TASK_HEIGHT) - 1));
            merkle(
                TASK_HEIGHT,
                offset + (s << TASK_HEIGHT),
                sub_target,
                leaf,
                node,
            )
        })
        .collect();
    let mut auth = target
        .map(|t| subtrees[(t >> TASK_HEIGHT) as usize].1.clone())
        .unwrap_or_default();
    let roots: Vec<Node> = subtrees.into_iter().map(|(root, _)| root).collect();
    let (root, top_auth) = reduce(
        roots,
        TASK_HEIGHT,
        height,
        offset,
        target.map(|t| t >> TASK_HEIGHT),
        node,
        true,
    );
    auth.extend(top_auth);
    (root, auth)
}

/// Hashes `level` (nodes at height `from`) up to height `to`, collecting the siblings of `target`.
fn reduce<H>(
    mut level: Vec<Node>,
    from: usize,
    to: usize,
    offset: u64,
    mut target: Option<u64>,
    node: &H,
    parallel: bool,
) -> (Node, Vec<Node>)
where
    H: Fn(u32, u64, &Node, &Node) -> Node + Sync,
{
    let mut auth = Vec::with_capacity(to - from);
    for z in from..to {
        if let Some(t) = target {
            auth.push(level[(t ^ 1) as usize]);
            target = Some(t >> 1);
        }
        let base = offset >> (z + 1);
        let pair =
            |(j, pair): (usize, &[Node])| node(z as u32 + 1, base + j as u64, &pair[0], &pair[1]);
        level = if parallel {
            level.par_chunks(2).enumerate().map(pair).collect()
        } else {
            level.chunks(2).enumerate().map(pair).collect()
        };
    }
    (level[0], auth)
}

/// Climbs from `node0` at leaf `index` to the root with an authentication path (Algorithms 11 and 17).
fn climb(
    ctx: &Ctx,
    adrs: &mut Adrs,
    mut node0: Node,
    index: u32,
    auth: &[u8],
    height: usize,
) -> Node {
    for k in 0..height {
        adrs.height = k as u32 + 1;
        let sibling = node_at(auth, k);
        node0 = if (index >> k) & 1 == 0 {
            adrs.index /= 2;
            ctx.thash(adrs, &[&node0, &sibling])
        } else {
            adrs.index = (adrs.index - 1) / 2;
            ctx.thash(adrs, &[&sibling, &node0])
        };
    }
    node0
}

// ----- XMSS and the hypertree (FIPS 205, Sections 6 and 7) -------------------------------------------------------

/// Root of the XMSS tree at `adrs` (layer and tree set) and the authentication path of `target`.
fn xmss_tree(
    p: &Params,
    ctx: &Ctx,
    sk_seed: &Node,
    adrs: &Adrs,
    target: Option<u64>,
) -> (Node, Vec<Node>) {
    let leaf = |i: u64| {
        let mut a = *adrs;
        a.set_type_and_clear(WOTS_HASH);
        a.keypair = i as u32;
        wots_pk_gen(p, ctx, sk_seed, &a)
    };
    let node = |z: u32, i: u64, l: &Node, r: &Node| {
        let mut a = *adrs;
        a.set_type_and_clear(TREE);
        a.height = z;
        a.index = i as u32;
        ctx.thash(&a, &[l, r])
    };
    merkle(p.hp, 0, target, &leaf, &node)
}

/// xmss_sign (Algorithm 10): the WOTS+ signature, then the authentication path.
fn xmss_sign(p: &Params, ctx: &Ctx, msg: &Node, sk_seed: &Node, idx: u32, adrs: &Adrs) -> Vec<u8> {
    let (_, auth) = xmss_tree(p, ctx, sk_seed, adrs, Some(idx as u64));
    let mut a = *adrs;
    a.set_type_and_clear(WOTS_HASH);
    a.keypair = idx;
    let mut sig = wots_sign(p, ctx, msg, sk_seed, &a);
    for node in auth {
        sig.extend_from_slice(&node);
    }
    sig
}

/// xmss_pkFromSig (Algorithm 11).
fn xmss_pk_from_sig(p: &Params, ctx: &Ctx, idx: u32, sig: &[u8], msg: &Node, adrs: &Adrs) -> Node {
    let mut a = *adrs;
    a.set_type_and_clear(WOTS_HASH);
    a.keypair = idx;
    let wots_bytes = p.wots_len() * N;
    let node0 = wots_pk_from_sig(p, ctx, &sig[..wots_bytes], msg, &a);
    a.set_type_and_clear(TREE);
    a.index = idx;
    climb(ctx, &mut a, node0, idx, &sig[wots_bytes..], p.hp)
}

fn ht_sign(
    p: &Params,
    ctx: &Ctx,
    msg: &Node,
    sk_seed: &Node,
    mut idx_tree: u64,
    mut idx_leaf: u32,
) -> Vec<u8> {
    let mut adrs = Adrs {
        tree: idx_tree,
        ..Adrs::default()
    };
    let mut sig = xmss_sign(p, ctx, msg, sk_seed, idx_leaf, &adrs);
    let mut root = xmss_pk_from_sig(p, ctx, idx_leaf, &sig, msg, &adrs);
    for j in 1..p.d {
        idx_leaf = (idx_tree & ((1 << p.hp) - 1)) as u32;
        idx_tree >>= p.hp;
        adrs.layer = j as u32;
        adrs.tree = idx_tree;
        let layer_sig = xmss_sign(p, ctx, &root, sk_seed, idx_leaf, &adrs);
        if j < p.d - 1 {
            root = xmss_pk_from_sig(p, ctx, idx_leaf, &layer_sig, &root, &adrs);
        }
        sig.extend(layer_sig);
    }
    sig
}

fn ht_verify(
    p: &Params,
    ctx: &Ctx,
    msg: &Node,
    sig: &[u8],
    mut idx_tree: u64,
    mut idx_leaf: u32,
    root: &Node,
) -> bool {
    let xmss_bytes = (p.wots_len() + p.hp) * N;
    let mut adrs = Adrs {
        tree: idx_tree,
        ..Adrs::default()
    };
    let mut node = xmss_pk_from_sig(p, ctx, idx_leaf, &sig[..xmss_bytes], msg, &adrs);
    for j in 1..p.d {
        idx_leaf = (idx_tree & ((1 << p.hp) - 1)) as u32;
        idx_tree >>= p.hp;
        adrs.layer = j as u32;
        adrs.tree = idx_tree;
        node = xmss_pk_from_sig(
            p,
            ctx,
            idx_leaf,
            &sig[j * xmss_bytes..(j + 1) * xmss_bytes],
            &node,
            &adrs,
        );
    }
    &node == root
}

// ----- FORS (FIPS 205, Section 8) --------------------------------------------------------------------------------

fn fors_sk(ctx: &Ctx, sk_seed: &Node, adrs: &Adrs, idx: u64) -> Node {
    let mut sk_adrs = *adrs;
    sk_adrs.set_type_and_clear(FORS_PRF);
    sk_adrs.keypair = adrs.keypair;
    sk_adrs.index = idx as u32;
    ctx.thash(&sk_adrs, &[sk_seed])
}

/// fors_sign (Algorithm 16). `adrs` has type FORS_TREE and its key pair set.
fn fors_sign(p: &Params, ctx: &Ctx, md: &[u8], sk_seed: &Node, adrs: &Adrs) -> Vec<u8> {
    let leaf = |i: u64| {
        let sk = fors_sk(ctx, sk_seed, adrs, i);
        let mut a = *adrs;
        a.height = 0;
        a.index = i as u32;
        ctx.thash(&a, &[&sk])
    };
    let node = |z: u32, i: u64, l: &Node, r: &Node| {
        let mut a = *adrs;
        a.height = z;
        a.index = i as u32;
        ctx.thash(&a, &[l, r])
    };
    let mut sig = Vec::with_capacity(p.fors_sig_bytes());
    for (i, &idx) in base_2b(md, p.a, p.k).iter().enumerate() {
        let offset = (i as u64) << p.a;
        sig.extend_from_slice(&fors_sk(ctx, sk_seed, adrs, offset + idx as u64));
        let (_, auth) = merkle(p.a, offset, Some(idx as u64), &leaf, &node);
        for n in auth {
            sig.extend_from_slice(&n);
        }
    }
    sig
}

/// fors_pkFromSig (Algorithm 17).
fn fors_pk_from_sig(p: &Params, ctx: &Ctx, sig: &[u8], md: &[u8], adrs: &Adrs) -> Node {
    let tree_bytes = (1 + p.a) * N;
    let mut roots = Vec::with_capacity(p.k * N);
    for (i, &idx) in base_2b(md, p.a, p.k).iter().enumerate() {
        let tree = &sig[i * tree_bytes..(i + 1) * tree_bytes];
        let mut a = *adrs;
        a.height = 0;
        a.index = ((i as u64) << p.a) as u32 + idx;
        let leaf = ctx.thash(&a, &[&tree[..N]]);
        roots.extend_from_slice(&climb(ctx, &mut a, leaf, idx, &tree[N..], p.a));
    }
    let mut pk_adrs = *adrs;
    pk_adrs.set_type_and_clear(FORS_ROOTS);
    pk_adrs.keypair = adrs.keypair;
    ctx.thash(&pk_adrs, &[&roots])
}

// ----- SLH-DSA (FIPS 205, Sections 9 and 10) ----------------------------------------------------------------------

pub struct Keys {
    pub sk_seed: Node,
    pub sk_prf: Node,
    pub pk_seed: Node,
    pub pk_root: Node,
}

impl Keys {
    /// PK.seed || PK.root.
    pub fn public_key(&self) -> [u8; 2 * N] {
        let mut pk = [0u8; 2 * N];
        pk[..N].copy_from_slice(&self.pk_seed);
        pk[N..].copy_from_slice(&self.pk_root);
        pk
    }

    /// SK.seed || SK.prf || PK.seed || PK.root.
    pub fn secret_key(&self) -> [u8; 4 * N] {
        let mut sk = [0u8; 4 * N];
        sk[..N].copy_from_slice(&self.sk_seed);
        sk[N..2 * N].copy_from_slice(&self.sk_prf);
        sk[2 * N..].copy_from_slice(&self.public_key());
        sk
    }

    pub fn from_secret_key(sk: &[u8]) -> Option<Keys> {
        (sk.len() == 4 * N).then(|| Keys {
            sk_seed: node_at(sk, 0),
            sk_prf: node_at(sk, 1),
            pk_seed: node_at(sk, 2),
            pk_root: node_at(sk, 3),
        })
    }
}

/// slh_keygen_internal (Algorithm 18) from a 3n-byte seed SK.seed || SK.prf || PK.seed, as noble's keygen(seed).
pub fn keygen(p: &Params, seed: &[u8; 3 * N]) -> Keys {
    let (sk_seed, sk_prf, pk_seed) = (node_at(seed, 0), node_at(seed, 1), node_at(seed, 2));
    let ctx = Ctx::new(&pk_seed);
    let adrs = Adrs {
        layer: p.d as u32 - 1,
        ..Adrs::default()
    };
    let (pk_root, _) = xmss_tree(p, &ctx, &sk_seed, &adrs, None);
    Keys {
        sk_seed,
        sk_prf,
        pk_seed,
        pk_root,
    }
}

/// M' for pure mode with an empty context: toByte(0, 1) || toByte(0, 1) || M (Algorithm 22).
fn pure_message(msg: &[u8]) -> Vec<u8> {
    let mut m = vec![0u8, 0u8];
    m.extend_from_slice(msg);
    m
}

/// Splits the digest into md, idx_tree and idx_leaf (Algorithms 19 and 20).
fn split_digest<'a>(p: &Params, digest: &'a [u8]) -> (&'a [u8], u64, u32) {
    let (md, rest) = digest.split_at(p.md_bytes());
    let (tree, rest) = rest.split_at(p.tree_bytes());
    let tree_bits = p.h - p.hp;
    let idx_tree = if tree_bits == 0 {
        0
    } else {
        to_int(tree) & ((1u64 << tree_bits) - 1)
    };
    let idx_leaf = (to_int(&rest[..p.leaf_bytes()]) & ((1u64 << p.hp) - 1)) as u32;
    (md, idx_tree, idx_leaf)
}

/// slh_sign in pure mode with an empty context. `opt_rand = None` signs deterministically (opt_rand = PK.seed).
pub fn sign(p: &Params, keys: &Keys, msg: &[u8], opt_rand: Option<&Node>) -> Vec<u8> {
    let m = pure_message(msg);
    let ctx = Ctx::new(&keys.pk_seed);
    let r = trunc(&hmac_sha256(
        &keys.sk_prf,
        &[opt_rand.unwrap_or(&keys.pk_seed), &m],
    ));
    let digest = h_msg(p, &r, &keys.pk_seed, &keys.pk_root, &m);
    let (md, idx_tree, idx_leaf) = split_digest(p, &digest);

    let mut adrs = Adrs {
        tree: idx_tree,
        ..Adrs::default()
    };
    adrs.set_type_and_clear(FORS_TREE);
    adrs.keypair = idx_leaf;
    let sig_fors = fors_sign(p, &ctx, md, &keys.sk_seed, &adrs);
    let pk_fors = fors_pk_from_sig(p, &ctx, &sig_fors, md, &adrs);
    let sig_ht = ht_sign(p, &ctx, &pk_fors, &keys.sk_seed, idx_tree, idx_leaf);

    let mut sig = Vec::with_capacity(p.sig_bytes());
    sig.extend_from_slice(&r);
    sig.extend(sig_fors);
    sig.extend(sig_ht);
    sig
}

/// slh_verify in pure mode with an empty context.
pub fn verify(p: &Params, pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    if pk.len() != 2 * N || sig.len() != p.sig_bytes() {
        return false;
    }
    let (pk_seed, pk_root) = (node_at(pk, 0), node_at(pk, 1));
    let m = pure_message(msg);
    let ctx = Ctx::new(&pk_seed);
    let r = node_at(sig, 0);
    let digest = h_msg(p, &r, &pk_seed, &pk_root, &m);
    let (md, idx_tree, idx_leaf) = split_digest(p, &digest);

    let mut adrs = Adrs {
        tree: idx_tree,
        ..Adrs::default()
    };
    adrs.set_type_and_clear(FORS_TREE);
    adrs.keypair = idx_leaf;
    let fors_end = N + p.fors_sig_bytes();
    let pk_fors = fors_pk_from_sig(p, &ctx, &sig[N..fors_end], md, &adrs);
    ht_verify(
        p,
        &ctx,
        &pk_fors,
        &sig[fors_end..],
        idx_tree,
        idx_leaf,
        &pk_root,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes_match_the_standards() {
        assert_eq!(SHA2_128S.wots_len(), 35);
        assert_eq!(SHA2_128S.sig_bytes(), 7856);
        assert_eq!(
            SHA2_128S.md_bytes() + SHA2_128S.tree_bytes() + SHA2_128S.leaf_bytes(),
            SHA2_128S.m
        );
        assert_eq!(SHA2_128_24.wots_len(), 68);
        assert_eq!(SHA2_128_24.sig_bytes(), 3856);
        assert_eq!(
            SHA2_128_24.md_bytes() + SHA2_128_24.tree_bytes() + SHA2_128_24.leaf_bytes(),
            SHA2_128_24.m
        );
    }

    #[test]
    fn base_2b_reads_most_significant_bits_first() {
        assert_eq!(base_2b(&[0b1011_0100], 2, 4), vec![2, 3, 1, 0]);
        assert_eq!(base_2b(&[0x12, 0x34, 0x56], 12, 2), vec![0x123, 0x456]);
        assert_eq!(
            base_2b(&[0xab, 0xcd, 0xef, 0x01, 0x23, 0x45], 24, 2),
            vec![0xabcdef, 0x012345]
        );
    }

    #[test]
    fn sha2_128s_round_trip() {
        let keys = keygen(&SHA2_128S, &[7u8; 48]);
        let sig = sign(&SHA2_128S, &keys, b"capweir", None);
        assert!(verify(&SHA2_128S, &keys.public_key(), b"capweir", &sig));
        let mut bad = sig.clone();
        bad[100] ^= 1;
        assert!(!verify(&SHA2_128S, &keys.public_key(), b"capweir", &bad));
        assert!(!verify(&SHA2_128S, &keys.public_key(), b"capweis", &sig));
    }
}
