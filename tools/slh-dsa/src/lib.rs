//! NIST FIPS 205 SLH-DSA with the SHA2 instantiation for security category 1 (FIPS 205, Section 11.2.1).
//!
//! Two parameter sets share the same algorithms:
//! - SLH-DSA-SHA2-128s from FIPS 205, Table 2;
//! - SLH-DSA-SHA2-128-24 from NIST SP 800-230 (initial public draft, April 2026), which limits a key to 2^24
//!   signatures in exchange for a 3,856-byte signature and a much cheaper verification.
//!
//! Signing builds the Merkle trees it needs on every core (the default `parallel` feature). SLH-DSA-SHA2-128-24 has
//! a single XMSS tree (d = 1) of 2^22 leaves: building it is about 1.2 billion SHA-256 compressions, paid once by
//! key generation. A signer that keeps a [`TreeCache`] (16 KiB of public nodes) skips it, which leaves the six
//! 2^24-leaf FORS trees, about 0.3 billion compressions per signature; without the cache a signature costs about
//! 1.5 billion. Use a release build. The 128s path is checked byte for byte against noble-post-quantum by
//! `sdk/scripts/gen-fixtures-128-24.ts`.
//!
//! [`parts`] splits signing and key generation into independent pieces for callers that run them on workers of
//! their own, such as the SDK's WebAssembly build; [`sign`] runs the same pieces on rayon's threads.

#[cfg(feature = "parallel")]
use rayon::prelude::*;
use sha2::{Digest, Sha256};

#[cfg(any(test, all(target_arch = "wasm32", target_feature = "simd128")))]
mod lanes;
pub mod parts;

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

/// `f(0), ..., f(n - 1)`, computed on every core with the `parallel` feature.
fn map_range<T, F>(n: u64, f: F) -> Vec<T>
where
    T: Send,
    F: Fn(u64) -> T + Sync + Send,
{
    #[cfg(feature = "parallel")]
    return (0..n).into_par_iter().map(f).collect();
    #[cfg(not(feature = "parallel"))]
    return (0..n).map(f).collect();
}

/// `(a(), b())`, run side by side with the `parallel` feature.
fn join<A, B, RA, RB>(a: A, b: B) -> (RA, RB)
where
    A: FnOnce() -> RA + Send,
    B: FnOnce() -> RB + Send,
    RA: Send,
    RB: Send,
{
    #[cfg(feature = "parallel")]
    return rayon::join(a, b);
    #[cfg(not(feature = "parallel"))]
    return (a(), b());
}

/// The leaves and inner nodes of a Merkle tree. [`merkle`] and [`reduce`] ask for a whole level at a time, so that an
/// implementation can hash several entries at once; the WebAssembly build hashes four (see `lanes`).
trait TreeHash: Sync {
    fn leaf(&self, i: u64) -> Node;
    /// The node at height `z` whose global index is `i`, from its children.
    fn node(&self, z: u32, i: u64, l: &Node, r: &Node) -> Node;

    /// Leaves `first..first + out.len()`.
    fn leaves(&self, first: u64, out: &mut [Node]) {
        for (j, slot) in out.iter_mut().enumerate() {
            *slot = self.leaf(first + j as u64);
        }
    }

    /// The nodes at height `z` whose global indices start at `first`, from `children`, twice as many.
    fn nodes(&self, z: u32, first: u64, children: &[Node], out: &mut [Node]) {
        for (j, slot) in out.iter_mut().enumerate() {
            *slot = self.node(z, first + j as u64, &children[2 * j], &children[2 * j + 1]);
        }
    }
}

/// Root of the tree over leaves `offset + i`, i < 2^height, and the authentication path of leaf `offset + target`
/// when a target is given. Nodes get their global indices, so a FORS tree starting at leaf i * 2^a gets the indices
/// FIPS 205 Algorithm 15 uses.
fn merkle<T: TreeHash>(
    height: usize,
    offset: u64,
    target: Option<u64>,
    tree: &T,
) -> (Node, Vec<Node>) {
    if height <= TASK_HEIGHT {
        let mut level = vec![[0u8; N]; 1 << height];
        tree.leaves(offset, &mut level);
        return reduce(level, 0, height, offset, target, tree);
    }
    let top = height - TASK_HEIGHT;
    let subtrees: Vec<(Node, Vec<Node>)> = map_range(1u64 << top, |s| {
        let sub_target = target
            .filter(|t| t >> TASK_HEIGHT == s)
            .map(|t| t & ((1 << TASK_HEIGHT) - 1));
        merkle(TASK_HEIGHT, offset + (s << TASK_HEIGHT), sub_target, tree)
    });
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
        tree,
    );
    auth.extend(top_auth);
    (root, auth)
}

/// Hashes `level` (nodes at height `from`) up to height `to`, collecting the siblings of `target`.
fn reduce<T: TreeHash>(
    mut level: Vec<Node>,
    from: usize,
    to: usize,
    offset: u64,
    mut target: Option<u64>,
    tree: &T,
) -> (Node, Vec<Node>) {
    let mut auth = Vec::with_capacity(to - from);
    for z in from..to {
        if let Some(t) = target {
            auth.push(level[(t ^ 1) as usize]);
            target = Some(t >> 1);
        }
        let mut next = vec![[0u8; N]; level.len() / 2];
        tree.nodes(z as u32 + 1, offset >> (z + 1), &level, &mut next);
        level = next;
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

/// Leaf `i` of the XMSS tree at `adrs`: the WOTS+ public key of key pair i.
fn xmss_leaf(p: &Params, ctx: &Ctx, sk_seed: &Node, adrs: &Adrs, i: u64) -> Node {
    let mut a = *adrs;
    a.set_type_and_clear(WOTS_HASH);
    a.keypair = i as u32;
    wots_pk_gen(p, ctx, sk_seed, &a)
}

/// The node at height `z` and index `i` of the XMSS tree at `adrs`, from its children.
fn xmss_node(ctx: &Ctx, adrs: &Adrs, z: u32, i: u64, l: &Node, r: &Node) -> Node {
    let mut a = *adrs;
    a.set_type_and_clear(TREE);
    a.height = z;
    a.index = i as u32;
    ctx.thash(&a, &[l, r])
}

/// The XMSS tree at `adrs` (layer and tree set): WOTS+ public keys as leaves.
struct XmssTree<'a> {
    p: &'a Params,
    ctx: &'a Ctx,
    sk_seed: &'a Node,
    adrs: Adrs,
}

/// For trees whose leaves are never built here (the levels above a tree cache).
const NO_SEED: Node = [0; N];

impl TreeHash for XmssTree<'_> {
    fn leaf(&self, i: u64) -> Node {
        xmss_leaf(self.p, self.ctx, self.sk_seed, &self.adrs, i)
    }
    fn node(&self, z: u32, i: u64, l: &Node, r: &Node) -> Node {
        xmss_node(self.ctx, &self.adrs, z, i, l, r)
    }
    #[cfg(all(target_arch = "wasm32", target_feature = "simd128"))]
    fn leaves(&self, first: u64, out: &mut [Node]) {
        self.leaves_in_lanes::<[core::arch::wasm32::v128; 2], 8>(first, out);
    }
    #[cfg(all(target_arch = "wasm32", target_feature = "simd128"))]
    fn nodes(&self, z: u32, first: u64, children: &[Node], out: &mut [Node]) {
        self.nodes_in_lanes::<[core::arch::wasm32::v128; 2], 8>(z, first, children, out);
    }
}

#[cfg(any(test, all(target_arch = "wasm32", target_feature = "simd128")))]
impl XmssTree<'_> {
    fn leaves_in_lanes<L: lanes::Lanes<W>, const W: usize>(&self, first: u64, out: &mut [Node]) {
        lanes::in_groups(
            out,
            |j| self.leaf(first + j as u64),
            |j| {
                wots_pk_gen_lanes::<L, W>(
                    self.p,
                    self.ctx,
                    self.sk_seed,
                    &self.adrs,
                    first + j as u64,
                )
            },
        );
    }

    fn nodes_in_lanes<L: lanes::Lanes<W>, const W: usize>(
        &self,
        z: u32,
        first: u64,
        children: &[Node],
        out: &mut [Node],
    ) {
        lanes::in_groups(
            out,
            |j| self.node(z, first + j as u64, &children[2 * j], &children[2 * j + 1]),
            |j| {
                let adrs: [Adrs; W] = std::array::from_fn(|k| {
                    let mut a = self.adrs;
                    a.set_type_and_clear(TREE);
                    a.height = z;
                    a.index = (first + (j + k) as u64) as u32;
                    a
                });
                let pairs: [[&[u8]; 2]; W] = std::array::from_fn(|k| {
                    [&children[2 * (j + k)][..], &children[2 * (j + k) + 1][..]]
                });
                lanes::thash_lanes::<L, W>(self.ctx, &adrs, std::array::from_fn(|k| &pairs[k][..]))
            },
        );
    }
}

/// [`wots_pk_gen`] for key pairs `first..first + W` of the XMSS tree at `adrs`, in lanes.
#[cfg(any(test, all(target_arch = "wasm32", target_feature = "simd128")))]
fn wots_pk_gen_lanes<L: lanes::Lanes<W>, const W: usize>(
    p: &Params,
    ctx: &Ctx,
    sk_seed: &Node,
    adrs: &Adrs,
    first: u64,
) -> [Node; W] {
    let base: [Adrs; W] = std::array::from_fn(|k| {
        let mut a = *adrs;
        a.set_type_and_clear(WOTS_HASH);
        a.keypair = (first + k as u64) as u32;
        a
    });
    let seed: [&[u8]; 1] = [sk_seed];
    let mut ends: [Vec<u8>; W] = std::array::from_fn(|_| Vec::with_capacity(p.wots_len() * N));
    for i in 0..p.wots_len() as u32 {
        let prf = base.map(|mut a| {
            let keypair = a.keypair;
            a.set_type_and_clear(WOTS_PRF);
            a.keypair = keypair;
            a.height = i;
            a
        });
        let mut tmp = lanes::thash_lanes::<L, W>(ctx, &prf, [&seed[..]; W]);
        for step in 0..p.w() - 1 {
            let hash = base.map(|mut a| {
                a.height = i;
                a.index = step;
                a
            });
            let prev = tmp;
            let inputs: [[&[u8]; 1]; W] = std::array::from_fn(|k| [&prev[k][..]]);
            tmp = lanes::thash_lanes::<L, W>(ctx, &hash, std::array::from_fn(|k| &inputs[k][..]));
        }
        for (end, node) in ends.iter_mut().zip(&tmp) {
            end.extend_from_slice(node);
        }
    }
    let pk = base.map(|mut a| {
        let keypair = a.keypair;
        a.set_type_and_clear(WOTS_PK);
        a.keypair = keypair;
        a
    });
    let inputs: [[&[u8]; 1]; W] = std::array::from_fn(|k| [&ends[k][..]]);
    lanes::thash_lanes::<L, W>(ctx, &pk, std::array::from_fn(|k| &inputs[k][..]))
}

/// Root of the XMSS tree at `adrs` (layer and tree set) and the authentication path of `target`.
fn xmss_tree(
    p: &Params,
    ctx: &Ctx,
    sk_seed: &Node,
    adrs: &Adrs,
    target: Option<u64>,
) -> (Node, Vec<Node>) {
    let tree = XmssTree {
        p,
        ctx,
        sk_seed,
        adrs: *adrs,
    };
    merkle(p.hp, 0, target, &tree)
}

// ----- tree cache for single-tree parameter sets ------------------------------------------------------------------

/// Height of the cached level: the roots of the subtrees one task builds.
const CACHE_HEIGHT: usize = TASK_HEIGHT;

/// The nodes at height 12 of the single XMSS tree of a d = 1 key, left to right: 1,024 nodes (16 KiB) for
/// SLH-DSA-SHA2-128-24.
///
/// Every signature of such a key uses the same tree. With this level a signature rebuilds only the 4,096-leaf
/// subtree under its leaf instead of all 2^22 leaves, and the FORS trees become the only real work. The nodes are
/// public values, hashes of WOTS+ public keys like the nodes authentication paths reveal, so the cache can be
/// stored and copied like the public key. It is checked against the public key whenever it is built or loaded.
pub struct TreeCache {
    public_key: [u8; 2 * N],
    nodes: Vec<Node>,
}

impl TreeCache {
    /// Builds the cache of an existing key, at the cost of a key generation.
    pub fn build(p: &Params, keys: &Keys) -> Result<TreeCache, String> {
        check_single_tree(p)?;
        let ctx = Ctx::new(&keys.pk_seed);
        let adrs = Adrs::default();
        let nodes = xmss_level(p, &ctx, &keys.sk_seed, &adrs, 0, cached_count(p) as u64);
        if level_path(p, &ctx, &adrs, &nodes, None).0 != keys.pk_root {
            return Err("the secret key does not match its own public key".into());
        }
        Ok(TreeCache {
            public_key: keys.public_key(),
            nodes,
        })
    }

    /// Loads a cache written by [`TreeCache::to_bytes`] and checks that it hashes to the public key's root.
    pub fn from_bytes(p: &Params, public_key: &[u8], bytes: &[u8]) -> Result<TreeCache, String> {
        check_single_tree(p)?;
        let public_key: [u8; 2 * N] = public_key
            .try_into()
            .map_err(|_| format!("public key must be {} bytes", 2 * N))?;
        let count = cached_count(p);
        if bytes.len() != count * N {
            return Err(format!(
                "a {} tree cache is {} bytes, got {}",
                p.name,
                count * N,
                bytes.len()
            ));
        }
        let nodes: Vec<Node> = (0..count).map(|i| node_at(bytes, i)).collect();
        let (pk_seed, pk_root) = (node_at(&public_key, 0), node_at(&public_key, 1));
        let ctx = Ctx::new(&pk_seed);
        if level_path(p, &ctx, &Adrs::default(), &nodes, None).0 != pk_root {
            return Err("the tree cache does not belong to this public key".into());
        }
        Ok(TreeCache { public_key, nodes })
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        self.nodes.concat()
    }

    /// The public key the cache belongs to.
    pub fn public_key(&self) -> [u8; 2 * N] {
        self.public_key
    }
}

fn check_single_tree(p: &Params) -> Result<(), String> {
    if p.d == 1 && p.hp > CACHE_HEIGHT {
        Ok(())
    } else {
        Err(format!("{} has no single tree to cache", p.name))
    }
}

/// Number of nodes in the cached level of a single-tree set.
fn cached_count(p: &Params) -> usize {
    1 << (p.hp - CACHE_HEIGHT)
}

/// Nodes `from..to` at height CACHE_HEIGHT of the XMSS tree at `adrs`, one parallel task per subtree.
fn xmss_level(p: &Params, ctx: &Ctx, sk_seed: &Node, adrs: &Adrs, from: u64, to: u64) -> Vec<Node> {
    let tree = XmssTree {
        p,
        ctx,
        sk_seed,
        adrs: *adrs,
    };
    map_range(to - from, |j| {
        merkle(CACHE_HEIGHT, (from + j) << CACHE_HEIGHT, None, &tree).0
    })
}

/// The root above the cached level and, for subtree `target`, the authentication path from there up.
fn level_path(
    p: &Params,
    ctx: &Ctx,
    adrs: &Adrs,
    nodes: &[Node],
    target: Option<u64>,
) -> (Node, Vec<Node>) {
    let tree = XmssTree {
        p,
        ctx,
        sk_seed: &NO_SEED,
        adrs: *adrs,
    };
    reduce(nodes.to_vec(), CACHE_HEIGHT, p.hp, 0, target, &tree)
}

/// The root of the CACHE_HEIGHT subtree that holds leaf `idx`, and the leaf's authentication path inside it.
fn subtree_auth_path(
    p: &Params,
    ctx: &Ctx,
    sk_seed: &Node,
    adrs: &Adrs,
    idx: u32,
) -> (Node, Vec<Node>) {
    let tree = XmssTree {
        p,
        ctx,
        sk_seed,
        adrs: *adrs,
    };
    let subtree = idx as u64 >> CACHE_HEIGHT;
    let in_subtree = idx as u64 & ((1 << CACHE_HEIGHT) - 1);
    merkle(
        CACHE_HEIGHT,
        subtree << CACHE_HEIGHT,
        Some(in_subtree),
        &tree,
    )
}

/// Authentication path of leaf `idx`: its own subtree supplies the lower CACHE_HEIGHT siblings, the cache the rest.
/// `lower` is that subtree's root and path when they were computed elsewhere. Either way the subtree's root must
/// be the cached node, so a subtree built wrong is refused before anything is signed.
fn cached_auth_path(
    p: &Params,
    ctx: &Ctx,
    sk_seed: &Node,
    adrs: &Adrs,
    idx: u32,
    cache: &TreeCache,
    lower: Option<(Node, Vec<Node>)>,
) -> Result<Vec<Node>, String> {
    let subtree = idx as u64 >> CACHE_HEIGHT;
    let (root, mut auth) = lower.unwrap_or_else(|| subtree_auth_path(p, ctx, sk_seed, adrs, idx));
    if root != cache.nodes[subtree as usize] {
        return Err(
            "the subtree under the signing leaf does not match the tree cache (a fault or another key)".into(),
        );
    }
    auth.extend(level_path(p, ctx, adrs, &cache.nodes, Some(subtree)).1);
    Ok(auth)
}

/// xmss_sign (Algorithm 10): the WOTS+ signature, then the authentication path, built from the whole tree unless
/// it is given.
fn xmss_sign(
    p: &Params,
    ctx: &Ctx,
    msg: &Node,
    sk_seed: &Node,
    idx: u32,
    adrs: &Adrs,
    auth: Option<Vec<Node>>,
) -> Vec<u8> {
    let auth = auth.unwrap_or_else(|| xmss_tree(p, ctx, sk_seed, adrs, Some(idx as u64)).1);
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

/// ht_sign (Algorithm 12). `auth0` is the layer-0 authentication path when it is already known (from a tree
/// cache, which covers the whole hypertree when d = 1); otherwise each layer's tree is built.
fn ht_sign(
    p: &Params,
    ctx: &Ctx,
    msg: &Node,
    sk_seed: &Node,
    mut idx_tree: u64,
    mut idx_leaf: u32,
    auth0: Option<Vec<Node>>,
) -> Vec<u8> {
    let mut adrs = Adrs {
        tree: idx_tree,
        ..Adrs::default()
    };
    let mut sig = xmss_sign(p, ctx, msg, sk_seed, idx_leaf, &adrs, auth0);
    let mut root = xmss_pk_from_sig(p, ctx, idx_leaf, &sig, msg, &adrs);
    for j in 1..p.d {
        idx_leaf = (idx_tree & ((1 << p.hp) - 1)) as u32;
        idx_tree >>= p.hp;
        adrs.layer = j as u32;
        adrs.tree = idx_tree;
        let layer_sig = xmss_sign(p, ctx, &root, sk_seed, idx_leaf, &adrs, None);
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

/// ADRS of FORS key pair `idx_leaf` under hypertree tree `idx_tree`, of type FORS_TREE.
fn fors_adrs(idx_tree: u64, idx_leaf: u32) -> Adrs {
    let mut adrs = Adrs {
        tree: idx_tree,
        ..Adrs::default()
    };
    adrs.set_type_and_clear(FORS_TREE);
    adrs.keypair = idx_leaf;
    adrs
}

/// FORS leaf `i`, counted across all k trees: F of its secret value (Algorithm 15 at height 0).
fn fors_leaf(ctx: &Ctx, sk_seed: &Node, adrs: &Adrs, i: u64) -> Node {
    let sk = fors_sk(ctx, sk_seed, adrs, i);
    let mut a = *adrs;
    a.height = 0;
    a.index = i as u32;
    ctx.thash(&a, &[&sk])
}

/// The FORS node at height `z` and global index `i`, from its children.
fn fors_node(ctx: &Ctx, adrs: &Adrs, z: u32, i: u64, l: &Node, r: &Node) -> Node {
    let mut a = *adrs;
    a.height = z;
    a.index = i as u32;
    ctx.thash(&a, &[l, r])
}

/// The FORS trees of one key pair: `adrs` has type FORS_TREE and its key pair set.
struct ForsTree<'a> {
    ctx: &'a Ctx,
    sk_seed: &'a Node,
    adrs: Adrs,
}

impl TreeHash for ForsTree<'_> {
    fn leaf(&self, i: u64) -> Node {
        fors_leaf(self.ctx, self.sk_seed, &self.adrs, i)
    }
    fn node(&self, z: u32, i: u64, l: &Node, r: &Node) -> Node {
        fors_node(self.ctx, &self.adrs, z, i, l, r)
    }
    #[cfg(all(target_arch = "wasm32", target_feature = "simd128"))]
    fn leaves(&self, first: u64, out: &mut [Node]) {
        self.leaves_in_lanes::<[core::arch::wasm32::v128; 2], 8>(first, out);
    }
    #[cfg(all(target_arch = "wasm32", target_feature = "simd128"))]
    fn nodes(&self, z: u32, first: u64, children: &[Node], out: &mut [Node]) {
        self.nodes_in_lanes::<[core::arch::wasm32::v128; 2], 8>(z, first, children, out);
    }
}

#[cfg(any(test, all(target_arch = "wasm32", target_feature = "simd128")))]
impl ForsTree<'_> {
    fn leaves_in_lanes<L: lanes::Lanes<W>, const W: usize>(&self, first: u64, out: &mut [Node]) {
        lanes::in_groups(
            out,
            |j| self.leaf(first + j as u64),
            |j| {
                let index = |k: usize| (first + (j + k) as u64) as u32;
                let prf: [Adrs; W] = std::array::from_fn(|k| {
                    let mut a = self.adrs;
                    a.set_type_and_clear(FORS_PRF);
                    a.keypair = self.adrs.keypair;
                    a.index = index(k);
                    a
                });
                let seed: [&[u8]; 1] = [self.sk_seed];
                let sk = lanes::thash_lanes::<L, W>(self.ctx, &prf, [&seed[..]; W]);
                let leaf: [Adrs; W] = std::array::from_fn(|k| {
                    let mut a = self.adrs;
                    a.height = 0;
                    a.index = index(k);
                    a
                });
                let inputs: [[&[u8]; 1]; W] = std::array::from_fn(|k| [&sk[k][..]]);
                lanes::thash_lanes::<L, W>(self.ctx, &leaf, std::array::from_fn(|k| &inputs[k][..]))
            },
        );
    }

    fn nodes_in_lanes<L: lanes::Lanes<W>, const W: usize>(
        &self,
        z: u32,
        first: u64,
        children: &[Node],
        out: &mut [Node],
    ) {
        lanes::in_groups(
            out,
            |j| self.node(z, first + j as u64, &children[2 * j], &children[2 * j + 1]),
            |j| {
                let adrs: [Adrs; W] = std::array::from_fn(|k| {
                    let mut a = self.adrs;
                    a.height = z;
                    a.index = (first + (j + k) as u64) as u32;
                    a
                });
                let pairs: [[&[u8]; 2]; W] = std::array::from_fn(|k| {
                    [&children[2 * (j + k)][..], &children[2 * (j + k) + 1][..]]
                });
                lanes::thash_lanes::<L, W>(self.ctx, &adrs, std::array::from_fn(|k| &pairs[k][..]))
            },
        );
    }
}

/// fors_pkFromSig (Algorithm 17); `leaves` holds the index of the revealed leaf in each tree.
fn fors_pk_from_sig(p: &Params, ctx: &Ctx, sig: &[u8], leaves: &[u32], adrs: &Adrs) -> Node {
    let tree_bytes = (1 + p.a) * N;
    let mut roots = Vec::with_capacity(p.k * N);
    for (i, &idx) in leaves.iter().enumerate() {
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
    keygen_with_cache(p, seed).0
}

/// [`keygen`], also returning the [`TreeCache`] of a d = 1 set, which key generation computes anyway.
pub fn keygen_with_cache(p: &Params, seed: &[u8; 3 * N]) -> (Keys, Option<TreeCache>) {
    let (sk_seed, sk_prf, pk_seed) = (node_at(seed, 0), node_at(seed, 1), node_at(seed, 2));
    let ctx = Ctx::new(&pk_seed);
    let adrs = Adrs {
        layer: p.d as u32 - 1,
        ..Adrs::default()
    };
    let (pk_root, nodes) = if check_single_tree(p).is_ok() {
        let nodes = xmss_level(p, &ctx, &sk_seed, &adrs, 0, cached_count(p) as u64);
        (level_path(p, &ctx, &adrs, &nodes, None).0, Some(nodes))
    } else {
        (xmss_tree(p, &ctx, &sk_seed, &adrs, None).0, None)
    };
    let keys = Keys {
        sk_seed,
        sk_prf,
        pk_seed,
        pk_root,
    };
    let cache = nodes.map(|nodes| TreeCache {
        public_key: keys.public_key(),
        nodes,
    });
    (keys, cache)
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

/// Each FORS tree is built as 2^NATIVE_SPLIT subtrees, the parallel tasks of [`sign`]. Any split gives the same
/// signature.
const NATIVE_SPLIT: u32 = 4;

/// slh_sign in pure mode with an empty context. `opt_rand = None` signs deterministically (opt_rand = PK.seed).
/// `cache`, for d = 1 sets only, spares rebuilding the XMSS tree and gives byte-identical signatures.
///
/// Every signature is verified before it is returned. Its plan (R, the leaves, the digest behind them) is computed
/// twice, once for the parts and once to assemble them, each part carries a hash of the plan it was built from, and
/// each revealed FORS leaf must climb to the root its part reports. A fault in the hypertree, the digest, the plan
/// or the key material therefore produces an error instead of a signature. A fault inside a FORS tree is
/// different: see [`sign_with`].
pub fn sign(
    p: &Params,
    keys: &Keys,
    msg: &[u8],
    opt_rand: Option<&Node>,
    cache: Option<&TreeCache>,
) -> Result<Vec<u8>, String> {
    sign_with(p, keys, msg, opt_rand, cache, false)
}

/// [`sign`], building every FORS tree twice when `redundant` and refusing to sign unless both agree.
///
/// Verification cannot catch a fault inside a FORS tree. A wrong node changes the FORS public key that the
/// signature itself yields, the WOTS+ key signs that wrong value, and the signature verifies. The damage shows up
/// later: when the same leaf signs again, with the correct FORS key, its one-time WOTS+ key has signed two
/// different values, which leaks key material that can be used to forge. Redundancy costs a second set of FORS
/// trees, about twice the signing time with a tree cache.
pub fn sign_with(
    p: &Params,
    keys: &Keys,
    msg: &[u8],
    opt_rand: Option<&Node>,
    cache: Option<&TreeCache>,
    redundant: bool,
) -> Result<Vec<u8>, String> {
    let request = parts::SignRequest {
        keys,
        msg,
        opt_rand,
        cache,
    };
    let plan = parts::SignPlan::new(p, &request, NATIVE_SPLIT.min(p.a as u32))?;
    let fors = || -> Result<Vec<parts::ForsPart>, String> {
        map_range(u64::from(plan.fors_tasks(p)), |task| {
            parts::fors_part(p, &plan, task as u32)
        })
        .into_iter()
        .collect()
    };
    let (first, xmss) = join(fors, || {
        cache.map(|_| parts::xmss_part(p, &plan)).transpose()
    });
    let mut fors_parts = first?;
    if redundant {
        fors_parts.extend(fors()?);
    }
    parts::finish(
        p,
        &request,
        plan.split,
        &fors_parts,
        xmss?.as_ref(),
        redundant,
    )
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

    let adrs = fors_adrs(idx_tree, idx_leaf);
    let fors_end = N + p.fors_sig_bytes();
    let leaves = base_2b(md, p.a, p.k);
    let pk_fors = fors_pk_from_sig(p, &ctx, &sig[N..fors_end], &leaves, &adrs);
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
        let sig = sign(&SHA2_128S, &keys, b"capweir", None, None).unwrap();
        assert!(verify(&SHA2_128S, &keys.public_key(), b"capweir", &sig));
        let mut bad = sig.clone();
        bad[100] ^= 1;
        assert!(!verify(&SHA2_128S, &keys.public_key(), b"capweir", &bad));
        assert!(!verify(&SHA2_128S, &keys.public_key(), b"capweis", &sig));
    }

    /// A d = 1 set small enough for debug builds that runs every code path of SLH-DSA-SHA2-128-24: a 2^14-leaf tree
    /// (four cached nodes), w = 4, and a digest without idx_tree bytes.
    const TOY_D1: Params = Params {
        name: "toy-d1",
        h: 14,
        d: 1,
        hp: 14,
        a: 6,
        k: 4,
        lgw: 2,
        m: 5,
    };

    #[test]
    fn tree_cache_gives_the_same_signatures_as_the_full_tree() {
        let p = TOY_D1;
        assert_eq!(p.md_bytes() + p.tree_bytes() + p.leaf_bytes(), p.m);
        let (keys, cache) = keygen_with_cache(&p, &[9u8; 48]);
        let cache = cache.expect("d = 1 sets get a cache");
        assert_eq!(cache.to_bytes().len(), 4 * N);

        for msg in [&b"capweir"[..], b"", &[0xff; 32]] {
            let full = sign(&p, &keys, msg, None, None).unwrap();
            assert_eq!(sign(&p, &keys, msg, None, Some(&cache)).unwrap(), full);
            assert!(verify(&p, &keys.public_key(), msg, &full));
        }
        let hedged = sign(&p, &keys, b"capweir", Some(&[1; N]), Some(&cache)).unwrap();
        assert_eq!(
            hedged,
            sign(&p, &keys, b"capweir", Some(&[1; N]), None).unwrap()
        );

        assert_eq!(
            TreeCache::build(&p, &keys).unwrap().to_bytes(),
            cache.to_bytes()
        );
        let loaded = TreeCache::from_bytes(&p, &keys.public_key(), &cache.to_bytes()).unwrap();
        assert_eq!(loaded.public_key(), keys.public_key());
        assert_eq!(
            sign(&p, &keys, b"x", None, Some(&loaded)).unwrap(),
            sign(&p, &keys, b"x", None, None).unwrap()
        );
    }

    #[test]
    fn tree_cache_rejects_tampering_and_other_keys() {
        let p = TOY_D1;
        let (keys, cache) = keygen_with_cache(&p, &[9u8; 48]);
        let bytes = cache.unwrap().to_bytes();
        for i in [0, 17, bytes.len() - 1] {
            let mut bad = bytes.clone();
            bad[i] ^= 1;
            assert!(TreeCache::from_bytes(&p, &keys.public_key(), &bad).is_err());
        }
        assert!(TreeCache::from_bytes(&p, &keys.public_key(), &bytes[N..]).is_err());

        let (other, other_cache) = keygen_with_cache(&p, &[8u8; 48]);
        assert!(TreeCache::from_bytes(&p, &other.public_key(), &bytes).is_err());
        let cache = TreeCache::from_bytes(&p, &keys.public_key(), &bytes).unwrap();
        assert!(sign(&p, &other, b"x", None, Some(&cache)).is_err());
        assert!(sign(&p, &keys, b"x", None, other_cache.as_ref()).is_err());

        let (keys_128s, none) = keygen_with_cache(&SHA2_128S, &[7u8; 48]);
        assert!(none.is_none());
        assert!(TreeCache::build(&SHA2_128S, &keys_128s).is_err());
    }

    #[test]
    fn trees_hashed_in_lanes_match_one_at_a_time() {
        let ctx = Ctx::new(&[3u8; N]);
        let sk_seed = [4u8; N];
        let one_at_a_time = |tree: &dyn TreeHash, first: u64, count: usize| {
            (0..count)
                .map(|j| tree.leaf(first + j as u64))
                .collect::<Vec<_>>()
        };
        let children: Vec<Node> = (0..18u8).map(|i| [i.wrapping_mul(13); N]).collect();
        let nodes_one_at_a_time = |tree: &dyn TreeHash, z: u32, first: u64| {
            (0..children.len() / 2)
                .map(|j| tree.node(z, first + j as u64, &children[2 * j], &children[2 * j + 1]))
                .collect::<Vec<_>>()
        };

        let fors = ForsTree {
            ctx: &ctx,
            sk_seed: &sk_seed,
            adrs: fors_adrs(0, 77),
        };
        let mut leaves = vec![[0u8; N]; 13]; // three groups of four and one more
        fors.leaves_in_lanes::<[u32; 4], 4>(5 << 20, &mut leaves);
        assert_eq!(leaves, one_at_a_time(&fors, 5 << 20, 13));
        let mut nodes = vec![[0u8; N]; 9];
        fors.nodes_in_lanes::<[u32; 8], 8>(3, 40, &children, &mut nodes);
        assert_eq!(nodes, nodes_one_at_a_time(&fors, 3, 40));

        for p in [SHA2_128_24, SHA2_128S] {
            let xmss = XmssTree {
                p: &p,
                ctx: &ctx,
                sk_seed: &sk_seed,
                adrs: Adrs {
                    layer: 2,
                    tree: 9,
                    ..Adrs::default()
                },
            };
            let mut leaves = vec![[0u8; N]; 6];
            xmss.leaves_in_lanes::<[u32; 8], 8>(4094, &mut leaves);
            assert_eq!(leaves, one_at_a_time(&xmss, 4094, 6), "{}", p.name);
            let mut nodes = vec![[0u8; N]; 9];
            xmss.nodes_in_lanes::<[u32; 4], 4>(7, 12, &children, &mut nodes);
            assert_eq!(nodes, nodes_one_at_a_time(&xmss, 7, 12), "{}", p.name);
        }
    }

    #[test]
    fn signatures_match_the_single_pass_signer() {
        // SHA-256 of keys and signatures from version 0.2.0, which built each FORS tree in one pass instead of
        // through `parts`. The 128-24 vectors in contracts/test/fixtures pin the real parameter set the same way.
        let hash = |bytes: &[u8]| -> String {
            Sha256::digest(bytes)
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect()
        };
        let (keys, cache) = keygen_with_cache(&TOY_D1, &[9u8; 48]);
        let cache = cache.unwrap();
        let toy = [
            (
                keys.public_key().to_vec(),
                "ae64d9e5da2943d3f4fd75eb9a0088474dc7035a32acd860caec4d287b9221ab",
            ),
            (
                cache.to_bytes(),
                "474c614e6146a99177871f888fd5109e3d5e3fb7e3c88022f9bf5aae00cb06fa",
            ),
            (
                sign(&TOY_D1, &keys, b"capweir", None, Some(&cache)).unwrap(),
                "4983c40aa102b8354bd3579512995fd776a2f7fda5b82f8bd669fae657db17fe",
            ),
            (
                sign(&TOY_D1, &keys, b"capweir", Some(&[1; N]), None).unwrap(),
                "0f6ce0aa68355a6f363a8929c4af864e8cc0838e480d646d9294207f4b5804da",
            ),
        ];
        let keys = keygen(&SHA2_128S, &[7u8; 48]);
        let standard = [
            (
                sign(&SHA2_128S, &keys, b"capweir", None, None).unwrap(),
                "7ed439d1eadb0be5556a0e064cae0edaa2d1a10a0e93d7d403d4756728a92cff",
            ),
            (
                sign(&SHA2_128S, &keys, b"capweir", Some(&[3; N]), None).unwrap(),
                "d20d827a83c158024ece29fa8081c04302bba48c0fb7343529cbebff06b37d7a",
            ),
        ];
        for (bytes, expected) in toy.iter().chain(&standard) {
            assert_eq!(&hash(bytes), expected);
        }
    }

    #[test]
    fn signatures_that_fail_verification_are_withheld() {
        let mut sk = keygen(&TOY_D1, &[9u8; 48]).secret_key();
        sk[4 * N - 1] ^= 1; // PK.root no longer matches SK.seed
        let keys = Keys::from_secret_key(&sk).unwrap();
        assert!(sign(&TOY_D1, &keys, b"x", None, None).is_err());
        assert!(TreeCache::build(&TOY_D1, &keys).is_err());
    }

    /// A known-answer vector from another project's implementations of SLH-DSA-SHA2-128-24. The fixture names its
    /// source, license and provenance. Keygen and deterministic signing must reproduce it byte for byte.
    #[test]
    #[cfg_attr(
        debug_assertions,
        ignore = "a full SLH-DSA-SHA2-128-24 key: run with --release"
    )]
    fn sha2_128_24_reproduces_a_third_party_vector() {
        let json =
            include_str!("../../../contracts/test/fixtures/slh-dsa-sha2-128-24-third-party.json");
        let field = |name: &str| -> Vec<u8> {
            let key = format!("\"{name}\": \"0x");
            let start = json.find(&key).expect(name) + key.len();
            let end = start + json[start..].find('"').expect(name);
            (start..end)
                .step_by(2)
                .map(|i| u8::from_str_radix(&json[i..i + 2], 16).expect(name))
                .collect()
        };
        let seed: [u8; 3 * N] = field("seed").try_into().unwrap();
        let opt_rand: Node = field("optRand").try_into().unwrap();
        let keys = keygen(&SHA2_128_24, &seed);
        assert_eq!(keys.public_key().to_vec(), field("publicKey"));
        let sig = sign(
            &SHA2_128_24,
            &keys,
            &field("message"),
            Some(&opt_rand),
            None,
        )
        .unwrap();
        assert_eq!(sig, field("signature"));
    }
}
