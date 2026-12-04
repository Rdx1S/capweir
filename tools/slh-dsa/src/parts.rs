//! Signing and key generation in independent pieces, for callers that run them on workers of their own. The SDK's
//! WebAssembly build spreads them over Web Workers; [`crate::sign`] runs the same pieces on rayon's threads.
//!
//! A SLH-DSA-SHA2-128-24 signature is dominated by its six FORS trees of 2^24 leaves. A [`SignPlan`] fixes what
//! the signature reveals: R, the XMSS leaf and one leaf per FORS tree. [`fors_part`] then builds one of the 2^split
//! subtrees of a FORS tree, and [`xmss_part`] the authentication path under the XMSS leaf. [`finish`] recomputes
//! the plan from the secret key, refuses any part built from another plan (each part carries a hash of the whole
//! plan), checks that the revealed FORS leaves climb to the roots their parts report, builds the levels above the
//! subtrees twice, assembles the signature and verifies it. Key generation splits the same way: [`cache_nodes`] builds a range of the tree
//! cache's level, and [`keygen_finish`] or [`cache_finish`] puts the ranges together.
//!
//! Plans and parts serialize to bytes, so they can cross a message channel without the caller reading them. A plan
//! carries SK.seed: it is as secret as the key.

use crate::{
    base_2b, cached_auth_path, cached_count, check_single_tree, climb, fors_adrs, fors_leaf,
    fors_node, fors_pk_from_sig, fors_sk, h_msg, hmac_sha256, ht_sign, level_path, merkle, node_at,
    pure_message, reduce, split_digest, subtree_auth_path, trunc, verify, xmss_level, Adrs, Ctx,
    Keys, Node, Params, TreeCache, CACHE_HEIGHT, N,
};
use sha2::{Digest, Sha256};
use std::fmt;

/// Largest split: 2^10 subtrees per FORS tree.
pub const MAX_SPLIT: u32 = 10;

const PLAN_TAG: &[u8; 4] = b"PLN1";
const FORS_TAG: &[u8; 4] = b"FRS2";
const XMSS_TAG: &[u8; 4] = b"XMS2";
const NODES_TAG: &[u8; 4] = b"NOD1";

/// What a signature is made from.
#[derive(Clone, Copy)]
pub struct SignRequest<'a> {
    pub keys: &'a Keys,
    pub msg: &'a [u8],
    /// `None` signs deterministically (opt_rand = PK.seed).
    pub opt_rand: Option<&'a Node>,
    /// The key's tree cache, for d = 1 sets.
    pub cache: Option<&'a TreeCache>,
}

/// What a signature reveals, fixed before any tree is built, and what its parts need to build them.
#[derive(Clone, PartialEq, Eq)]
pub struct SignPlan {
    /// The signature's randomizer R.
    pub r: Node,
    pub idx_tree: u64,
    pub idx_leaf: u32,
    /// The revealed leaf of each FORS tree.
    pub leaves: Vec<u32>,
    /// Each FORS tree is built as 2^split subtrees.
    pub split: u32,
    pk_seed: Node,
    sk_seed: Node,
}

impl SignPlan {
    pub fn new(p: &Params, request: &SignRequest, split: u32) -> Result<SignPlan, String> {
        let max = MAX_SPLIT.min(p.a as u32);
        if split > max {
            return Err(format!("the split must be at most {max}"));
        }
        let keys = request.keys;
        if let Some(cache) = request.cache {
            check_single_tree(p)?;
            if cache.public_key != keys.public_key() {
                return Err("the tree cache belongs to another key".into());
            }
        }
        let m = pure_message(request.msg);
        let r = trunc(&hmac_sha256(
            &keys.sk_prf,
            &[request.opt_rand.unwrap_or(&keys.pk_seed), &m],
        ));
        let digest = h_msg(p, &r, &keys.pk_seed, &keys.pk_root, &m);
        let (md, idx_tree, idx_leaf) = split_digest(p, &digest);
        Ok(SignPlan {
            r,
            idx_tree,
            idx_leaf,
            leaves: base_2b(md, p.a, p.k),
            split,
            pk_seed: keys.pk_seed,
            sk_seed: keys.sk_seed,
        })
    }

    /// Trunc_n(SHA-256) of the serialized plan, SK.seed included. Every part carries the tag of the plan it was
    /// built from, so a part built from another signature's plan, or from a copy of this one that a fault changed,
    /// is refused.
    pub fn tag(&self) -> Node {
        trunc(&Sha256::digest(self.to_bytes()))
    }

    /// Number of FORS parts: k trees of 2^split subtrees. Part `task` is subtree `task mod 2^split` of tree
    /// `task >> split`.
    pub fn fors_tasks(&self, p: &Params) -> u32 {
        (p.k as u32) << self.split
    }

    fn subtree_height(&self, p: &Params) -> usize {
        p.a - self.split as usize
    }

    /// The subtree of FORS tree `tree` that holds its revealed leaf.
    fn target(&self, p: &Params, tree: usize) -> u32 {
        self.leaves[tree] >> self.subtree_height(p)
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + 3 * N + 20 + 4 * self.leaves.len());
        out.extend_from_slice(PLAN_TAG);
        out.extend_from_slice(&self.pk_seed);
        out.extend_from_slice(&self.sk_seed);
        out.extend_from_slice(&self.r);
        out.extend_from_slice(&self.idx_tree.to_le_bytes());
        out.extend_from_slice(&self.idx_leaf.to_le_bytes());
        out.extend_from_slice(&self.split.to_le_bytes());
        out.extend_from_slice(&(self.leaves.len() as u32).to_le_bytes());
        for leaf in &self.leaves {
            out.extend_from_slice(&leaf.to_le_bytes());
        }
        out
    }

    pub fn from_bytes(p: &Params, bytes: &[u8]) -> Result<SignPlan, String> {
        let mut input = Reader(bytes);
        if input.take(4)? != PLAN_TAG {
            return Err("not a signing plan".into());
        }
        let (pk_seed, sk_seed, r) = (input.node()?, input.node()?, input.node()?);
        let (idx_tree, idx_leaf, split) = (input.u64()?, input.u32()?, input.u32()?);
        let k = input.u32()? as usize;
        if k != p.k {
            return Err(format!(
                "the plan has {k} FORS trees, {} has {}",
                p.name, p.k
            ));
        }
        let leaves = (0..k).map(|_| input.u32()).collect::<Result<Vec<_>, _>>()?;
        if !input.is_empty() {
            return Err("the plan has trailing bytes".into());
        }
        let tree_bits = p.h - p.hp;
        if split > MAX_SPLIT.min(p.a as u32)
            || u64::from(idx_leaf) >> p.hp != 0
            || (tree_bits < 64 && idx_tree >> tree_bits != 0)
            || leaves.iter().any(|&leaf| u64::from(leaf) >> p.a != 0)
        {
            return Err("the plan is out of range".into());
        }
        Ok(SignPlan {
            r,
            idx_tree,
            idx_leaf,
            leaves,
            split,
            pk_seed,
            sk_seed,
        })
    }
}

/// SK.seed stays out of debug output.
impl fmt::Debug for SignPlan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SignPlan")
            .field("r", &self.r)
            .field("idx_tree", &self.idx_tree)
            .field("idx_leaf", &self.idx_leaf)
            .field("leaves", &self.leaves)
            .field("split", &self.split)
            .field("pk_seed", &self.pk_seed)
            .finish_non_exhaustive()
    }
}

/// One of the 2^split subtrees of a FORS tree: its root, and the revealed leaf's authentication path inside it when
/// the subtree holds that leaf (empty otherwise).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ForsPart {
    /// The tag of the plan the part was built from ([`SignPlan::tag`]).
    pub plan: Node,
    pub tree: u32,
    pub sub: u32,
    pub split: u32,
    pub root: Node,
    pub auth: Vec<Node>,
}

/// Builds FORS part `task` of `plan` (see [`SignPlan::fors_tasks`]).
pub fn fors_part(p: &Params, plan: &SignPlan, task: u32) -> Result<ForsPart, String> {
    if task >= plan.fors_tasks(p) {
        return Err(format!("FORS part {task} is out of range"));
    }
    let (tree, sub) = (task >> plan.split, task & ((1 << plan.split) - 1));
    let height = plan.subtree_height(p);
    let ctx = Ctx::new(&plan.pk_seed);
    let adrs = fors_adrs(plan.idx_tree, plan.idx_leaf);
    let leaf = |i: u64| fors_leaf(&ctx, &plan.sk_seed, &adrs, i);
    let node = |z: u32, i: u64, l: &Node, r: &Node| fors_node(&ctx, &adrs, z, i, l, r);
    let offset = (u64::from(tree) << p.a) + (u64::from(sub) << height);
    let revealed = u64::from(plan.leaves[tree as usize]);
    let target = (revealed >> height == u64::from(sub)).then(|| revealed & ((1 << height) - 1));
    let (root, auth) = merkle(height, offset, target, &leaf, &node);
    Ok(ForsPart {
        plan: plan.tag(),
        tree,
        sub,
        split: plan.split,
        root,
        auth,
    })
}

/// The signing leaf's authentication path inside its height-12 subtree of the XMSS tree, and that subtree's root,
/// for a d = 1 set signing with a tree cache. [`finish`] checks the root against the cache.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct XmssPart {
    /// The tag of the plan the part was built from ([`SignPlan::tag`]).
    pub plan: Node,
    pub idx_leaf: u32,
    pub root: Node,
    pub auth: Vec<Node>,
}

/// Builds the XMSS part of `plan`: 4,096 WOTS+ public keys for SLH-DSA-SHA2-128-24.
pub fn xmss_part(p: &Params, plan: &SignPlan) -> Result<XmssPart, String> {
    check_single_tree(p)?;
    let ctx = Ctx::new(&plan.pk_seed);
    let adrs = Adrs {
        tree: plan.idx_tree,
        ..Adrs::default()
    };
    let (root, auth) = subtree_auth_path(p, &ctx, &plan.sk_seed, &adrs, plan.idx_leaf);
    Ok(XmssPart {
        plan: plan.tag(),
        idx_leaf: plan.idx_leaf,
        root,
        auth,
    })
}

/// Assembles and verifies the signature of `request` from its parts: every FORS part of a `split` once, or exactly
/// twice with `redundant`, where the two copies must be identical; and the XMSS part when signing with a tree cache
/// (without one, the path under the leaf is built here). Parts may come in any order.
pub fn finish(
    p: &Params,
    request: &SignRequest,
    split: u32,
    fors: &[ForsPart],
    xmss: Option<&XmssPart>,
    redundant: bool,
) -> Result<Vec<u8>, String> {
    let plan = SignPlan::new(p, request, split)?;
    let tag = plan.tag();
    let height = plan.subtree_height(p);
    let tasks = plan.fors_tasks(p) as usize;
    let mut slots: Vec<Option<&ForsPart>> = vec![None; tasks];
    let mut copies = vec![0u32; tasks];
    for part in fors {
        if part.plan != tag {
            return Err(
                "a FORS part was built from another plan (another signature, or a fault)".into(),
            );
        }
        if part.split != split || part.tree as usize >= p.k || part.sub >> split != 0 {
            return Err("a FORS part was built for another split".into());
        }
        let holds = plan.target(p, part.tree as usize) == part.sub;
        if part.auth.len() != if holds { height } else { 0 } {
            return Err("a FORS part has an authentication path of the wrong length".into());
        }
        let task = ((part.tree << split) | part.sub) as usize;
        match slots[task] {
            None => slots[task] = Some(part),
            Some(first) if first != part => {
                return Err(format!(
                    "two computations of FORS tree {}, subtree {} differ: a fault, so nothing was signed",
                    part.tree, part.sub
                ))
            }
            Some(_) => {}
        }
        copies[task] += 1;
    }
    let need = if redundant { 2 } else { 1 };
    let wrong = copies.iter().filter(|&&count| count != need).count();
    if wrong > 0 {
        return Err(format!(
            "{wrong} of {tasks} FORS subtrees did not arrive exactly {}",
            if redundant { "twice" } else { "once" }
        ));
    }
    let slots: Vec<&ForsPart> = slots.into_iter().flatten().collect();

    let keys = request.keys;
    let ctx = Ctx::new(&keys.pk_seed);
    let adrs = fors_adrs(plan.idx_tree, plan.idx_leaf);
    let node = |z: u32, i: u64, l: &Node, r: &Node| fors_node(&ctx, &adrs, z, i, l, r);
    let mut sig = Vec::with_capacity(p.sig_bytes());
    sig.extend_from_slice(&plan.r);
    for (tree, &revealed) in plan.leaves.iter().enumerate() {
        let offset = (tree as u64) << p.a;
        let subtrees = &slots[tree << split..(tree + 1) << split];
        let target = plan.target(p, tree);
        let part = subtrees[target as usize];

        // The secret is revealed from this plan, the path comes from a worker's: the leaf must climb through that
        // path to the root the worker reported, or the signature would sign a FORS key that is not the key's.
        let leaf_index = offset + u64::from(revealed);
        let sk = fors_sk(&ctx, &keys.sk_seed, &adrs, leaf_index);
        let mut a = adrs;
        a.height = 0;
        a.index = leaf_index as u32;
        let leaf = ctx.thash(&a, &[&sk]);
        let within = (u64::from(revealed) & ((1u64 << height) - 1)) as u32;
        let path = part.auth.concat();
        if climb(&ctx, &mut a, leaf, within, &path, height) != part.root {
            return Err(
                "a FORS part does not lead from the revealed leaf to its root (a fault): nothing was signed".into(),
            );
        }
        sig.extend_from_slice(&sk);
        sig.extend_from_slice(&path);

        // The levels above the subtrees, built twice: a fault in one computation stops the signature.
        let roots: Vec<Node> = subtrees.iter().map(|part| part.root).collect();
        let upper = reduce(
            roots.clone(),
            height,
            p.a,
            offset,
            Some(target.into()),
            &node,
            false,
        );
        if upper
            != reduce(
                roots,
                height,
                p.a,
                offset,
                Some(target.into()),
                &node,
                false,
            )
        {
            return Err(
                "the FORS levels above the subtrees came out differently twice (a fault): nothing was signed".into(),
            );
        }
        for node in upper.1 {
            sig.extend_from_slice(&node);
        }
    }
    let pk_fors = fors_pk_from_sig(p, &ctx, &sig[N..], &plan.leaves, &adrs);

    let layer0 = Adrs {
        tree: plan.idx_tree,
        ..Adrs::default()
    };
    let auth0 = match (request.cache, xmss) {
        (Some(cache), part) => {
            let lower =
                match part {
                    Some(part)
                        if part.plan == tag
                            && part.idx_leaf == plan.idx_leaf
                            && part.auth.len() == CACHE_HEIGHT =>
                    {
                        Some((part.root, part.auth.clone()))
                    }
                    Some(_) => return Err(
                        "the XMSS part was built from another plan (another signature, or a fault)"
                            .into(),
                    ),
                    None => None,
                };
            Some(cached_auth_path(
                p,
                &ctx,
                &keys.sk_seed,
                &layer0,
                plan.idx_leaf,
                cache,
                lower,
            )?)
        }
        (None, Some(_)) => return Err("an XMSS part needs the key's tree cache".into()),
        (None, None) => None,
    };
    sig.extend(ht_sign(
        p,
        &ctx,
        &pk_fors,
        &keys.sk_seed,
        plan.idx_tree,
        plan.idx_leaf,
        auth0,
    ));
    if !verify(p, &keys.public_key(), request.msg, &sig) {
        return Err(
            "the signature failed verification and was withheld (corrupted key material or a fault)".into(),
        );
    }
    Ok(sig)
}

/// Nodes `from..from + nodes.len()` of the tree cache's level, built for the key whose PK.seed is `pk_seed`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodesPart {
    pub pk_seed: Node,
    pub from: u32,
    pub nodes: Vec<Node>,
}

/// Builds nodes `from..to` of the tree cache's level: the roots of the height-12 subtrees of the key's XMSS tree,
/// 4,096 WOTS+ public keys each. SLH-DSA-SHA2-128-24 has 1,024 of them.
pub fn cache_nodes(
    p: &Params,
    pk_seed: &Node,
    sk_seed: &Node,
    from: u32,
    to: u32,
) -> Result<NodesPart, String> {
    check_single_tree(p)?;
    if from >= to || to as usize > cached_count(p) {
        return Err(format!(
            "tree cache nodes {from}..{to} are out of range (0..{})",
            cached_count(p)
        ));
    }
    let ctx = Ctx::new(pk_seed);
    let nodes = xmss_level(p, &ctx, sk_seed, &Adrs::default(), from.into(), to.into());
    Ok(NodesPart {
        pk_seed: *pk_seed,
        from,
        nodes,
    })
}

/// The cached level from parts that cover it exactly once, all built for `pk_seed`.
fn level(p: &Params, pk_seed: &Node, parts: &[NodesPart]) -> Result<Vec<Node>, String> {
    check_single_tree(p)?;
    let mut level: Vec<Option<Node>> = vec![None; cached_count(p)];
    for part in parts {
        if &part.pk_seed != pk_seed {
            return Err("a tree cache part belongs to another key".into());
        }
        let from = part.from as usize;
        let slots = from
            .checked_add(part.nodes.len())
            .and_then(|to| level.get_mut(from..to))
            .ok_or("a tree cache part is out of range")?;
        for (slot, node) in slots.iter_mut().zip(&part.nodes) {
            if slot.replace(*node).is_some() {
                return Err("two tree cache parts overlap".into());
            }
        }
    }
    let missing = level.iter().filter(|node| node.is_none()).count();
    if missing > 0 {
        return Err(format!("{missing} tree cache nodes are missing"));
    }
    Ok(level.into_iter().flatten().collect())
}

/// The key of a 48-byte seed, as [`crate::keygen`] makes it, and its tree cache, from the level that
/// [`cache_nodes`] built in parts.
pub fn keygen_finish(
    p: &Params,
    seed: &[u8; 3 * N],
    parts: &[NodesPart],
) -> Result<(Keys, TreeCache), String> {
    let (sk_seed, sk_prf, pk_seed) = (node_at(seed, 0), node_at(seed, 1), node_at(seed, 2));
    let nodes = level(p, &pk_seed, parts)?;
    let ctx = Ctx::new(&pk_seed);
    let pk_root = level_path(p, &ctx, &Adrs::default(), &nodes, None).0;
    let keys = Keys {
        sk_seed,
        sk_prf,
        pk_seed,
        pk_root,
    };
    let cache = TreeCache {
        public_key: keys.public_key(),
        nodes,
    };
    Ok((keys, cache))
}

/// The tree cache of an existing key from the level that [`cache_nodes`] built in parts, checked against the key's
/// public key.
pub fn cache_finish(p: &Params, keys: &Keys, parts: &[NodesPart]) -> Result<TreeCache, String> {
    let nodes = level(p, &keys.pk_seed, parts)?;
    let ctx = Ctx::new(&keys.pk_seed);
    if level_path(p, &ctx, &Adrs::default(), &nodes, None).0 != keys.pk_root {
        return Err(
            "the tree cache does not match the public key (a wrong secret key, or a part built wrong)".into(),
        );
    }
    Ok(TreeCache {
        public_key: keys.public_key(),
        nodes,
    })
}

/// A part in transit: what a worker sends back.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Part {
    Fors(ForsPart),
    Xmss(XmssPart),
    Nodes(NodesPart),
}

impl Part {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        let path = |out: &mut Vec<u8>, root: &Node, auth: &[Node]| {
            out.extend_from_slice(&(auth.len() as u32).to_le_bytes());
            out.extend_from_slice(root);
            for node in auth {
                out.extend_from_slice(node);
            }
        };
        match self {
            Part::Fors(part) => {
                out.extend_from_slice(FORS_TAG);
                out.extend_from_slice(&part.plan);
                for value in [part.tree, part.sub, part.split] {
                    out.extend_from_slice(&value.to_le_bytes());
                }
                path(&mut out, &part.root, &part.auth);
            }
            Part::Xmss(part) => {
                out.extend_from_slice(XMSS_TAG);
                out.extend_from_slice(&part.plan);
                out.extend_from_slice(&part.idx_leaf.to_le_bytes());
                path(&mut out, &part.root, &part.auth);
            }
            Part::Nodes(part) => {
                out.extend_from_slice(NODES_TAG);
                out.extend_from_slice(&part.pk_seed);
                out.extend_from_slice(&part.from.to_le_bytes());
                out.extend_from_slice(&(part.nodes.len() as u32).to_le_bytes());
                for node in &part.nodes {
                    out.extend_from_slice(node);
                }
            }
        }
        out
    }

    /// Parses a concatenation of serialized parts.
    pub fn parse_all(bytes: &[u8]) -> Result<Vec<Part>, String> {
        let mut input = Reader(bytes);
        let mut parts = Vec::new();
        while !input.is_empty() {
            let tag = input.take(4)?;
            parts.push(if tag == FORS_TAG {
                let (plan, tree, sub, split) =
                    (input.node()?, input.u32()?, input.u32()?, input.u32()?);
                let count = input.u32()?;
                let root = input.node()?;
                Part::Fors(ForsPart {
                    plan,
                    tree,
                    sub,
                    split,
                    root,
                    auth: input.nodes(count)?,
                })
            } else if tag == XMSS_TAG {
                let (plan, idx_leaf, count) = (input.node()?, input.u32()?, input.u32()?);
                let root = input.node()?;
                Part::Xmss(XmssPart {
                    plan,
                    idx_leaf,
                    root,
                    auth: input.nodes(count)?,
                })
            } else if tag == NODES_TAG {
                let (pk_seed, from, count) = (input.node()?, input.u32()?, input.u32()?);
                Part::Nodes(NodesPart {
                    pk_seed,
                    from,
                    nodes: input.nodes(count)?,
                })
            } else {
                return Err("not a signature or tree cache part".into());
            });
        }
        Ok(parts)
    }
}

/// Reads fields off the front of a byte string, refusing to run past its end.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
        if self.0.len() < n {
            return Err("a part or plan is truncated".into());
        }
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        Ok(head)
    }

    fn u32(&mut self) -> Result<u32, String> {
        let mut word = [0u8; 4];
        word.copy_from_slice(self.take(4)?);
        Ok(u32::from_le_bytes(word))
    }

    fn u64(&mut self) -> Result<u64, String> {
        let mut word = [0u8; 8];
        word.copy_from_slice(self.take(8)?);
        Ok(u64::from_le_bytes(word))
    }

    fn node(&mut self) -> Result<Node, String> {
        Ok(trunc(self.take(N)?))
    }

    fn nodes(&mut self, count: u32) -> Result<Vec<Node>, String> {
        let len = (count as usize)
            .checked_mul(N)
            .ok_or("a part is too long")?;
        let bytes = self.take(len)?;
        Ok((0..count as usize).map(|i| node_at(bytes, i)).collect())
    }

    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{keygen, keygen_with_cache, sign, sign_with, SHA2_128S};

    /// The d = 1 toy set of the crate's tests: a 2^14-leaf XMSS tree (four cached nodes) and four FORS trees of 2^6.
    const TOY: Params = Params {
        name: "toy-d1",
        h: 14,
        d: 1,
        hp: 14,
        a: 6,
        k: 4,
        lgw: 2,
        m: 5,
    };
    const SEED: [u8; 48] = [9u8; 48];

    fn toy() -> (Keys, TreeCache) {
        let (keys, cache) = keygen_with_cache(&TOY, &SEED);
        (keys, cache.unwrap())
    }

    fn parts_for(
        p: &Params,
        request: &SignRequest,
        split: u32,
    ) -> (Vec<ForsPart>, Option<XmssPart>) {
        let plan = SignPlan::new(p, request, split).unwrap();
        let fors = (0..plan.fors_tasks(p))
            .map(|task| fors_part(p, &plan, task).unwrap())
            .collect();
        let xmss = request.cache.map(|_| xmss_part(p, &plan).unwrap());
        (fors, xmss)
    }

    #[test]
    fn every_split_gives_the_signature_of_sign() {
        let (keys, cache) = toy();
        for opt_rand in [None, Some(&[5u8; N])] {
            let request = SignRequest {
                keys: &keys,
                msg: b"capweir",
                opt_rand,
                cache: Some(&cache),
            };
            let expected = sign(&TOY, &keys, b"capweir", opt_rand, Some(&cache)).unwrap();
            for split in 0..=TOY.a as u32 {
                let (mut fors, xmss) = parts_for(&TOY, &request, split);
                fors.reverse(); // any order
                assert_eq!(
                    finish(&TOY, &request, split, &fors, xmss.as_ref(), false).unwrap(),
                    expected,
                    "split {split}"
                );
            }
            // Without the XMSS part, finish builds the path under the leaf itself.
            let (fors, _) = parts_for(&TOY, &request, 2);
            assert_eq!(
                finish(&TOY, &request, 2, &fors, None, false).unwrap(),
                expected
            );
        }

        // A multi-layer set signs without a cache and without an XMSS part.
        let keys = keygen(&SHA2_128S, &[7u8; 48]);
        let request = SignRequest {
            keys: &keys,
            msg: b"capweir",
            opt_rand: None,
            cache: None,
        };
        let (fors, xmss) = parts_for(&SHA2_128S, &request, 3);
        assert!(xmss.is_none());
        assert_eq!(
            finish(&SHA2_128S, &request, 3, &fors, None, false).unwrap(),
            sign(&SHA2_128S, &keys, b"capweir", None, None).unwrap()
        );
    }

    #[test]
    fn plans_and_parts_survive_serialization() {
        let (keys, cache) = toy();
        let request = SignRequest {
            keys: &keys,
            msg: b"x",
            opt_rand: None,
            cache: Some(&cache),
        };
        let plan = SignPlan::new(&TOY, &request, 2).unwrap();
        assert_eq!(SignPlan::from_bytes(&TOY, &plan.to_bytes()).unwrap(), plan);
        let mut long = plan.to_bytes();
        long.push(0);
        assert!(SignPlan::from_bytes(&TOY, &long).is_err());
        assert!(SignPlan::from_bytes(&SHA2_128S, &plan.to_bytes()).is_err());
        assert!(SignPlan::new(&TOY, &request, TOY.a as u32 + 1).is_err());

        let (fors, xmss) = parts_for(&TOY, &request, 2);
        let mut all: Vec<Part> = fors.into_iter().map(Part::Fors).collect();
        all.push(Part::Xmss(xmss.unwrap()));
        all.push(Part::Nodes(
            cache_nodes(&TOY, &keys.pk_seed, &keys.sk_seed, 1, 3).unwrap(),
        ));
        let bytes: Vec<u8> = all.iter().flat_map(Part::to_bytes).collect();
        assert_eq!(Part::parse_all(&bytes).unwrap(), all);
        assert!(Part::parse_all(&bytes[..bytes.len() - 1]).is_err());
        assert!(Part::parse_all(b"FRS1").is_err());
        assert!(Part::parse_all(b"????").is_err());
    }

    #[test]
    fn finish_refuses_parts_that_do_not_fit() {
        let (keys, cache) = toy();
        let request = SignRequest {
            keys: &keys,
            msg: b"capweir",
            opt_rand: None,
            cache: Some(&cache),
        };
        let (fors, xmss) = parts_for(&TOY, &request, 2);
        let xmss = xmss.as_ref();
        let attempt = |fors: &[ForsPart], xmss| finish(&TOY, &request, 2, fors, xmss, false);
        assert!(attempt(&fors, xmss).is_ok());
        assert!(attempt(&fors[1..], xmss).is_err(), "a missing part");
        assert!(
            attempt(&[fors.clone(), fors[..1].to_vec()].concat(), xmss).is_err(),
            "an extra part"
        );

        let other = SignRequest {
            msg: b"other",
            ..request
        };
        let (other_fors, other_xmss) = parts_for(&TOY, &other, 2);
        let mut mixed = fors.clone();
        mixed[0] = other_fors[0].clone();
        assert!(
            attempt(&mixed, xmss).is_err(),
            "a part of another signature"
        );
        assert!(
            attempt(&fors, other_xmss.as_ref()).is_err(),
            "the XMSS part of another signature"
        );
        let (fors3, _) = parts_for(&TOY, &request, 3);
        assert!(attempt(&fors3, xmss).is_err(), "parts of another split");

        let mut wrong_root = xmss.unwrap().clone();
        wrong_root.root[0] ^= 1;
        assert!(
            attempt(&fors, Some(&wrong_root)).is_err(),
            "a subtree that the cache does not have"
        );
        let mut wrong_path = xmss.unwrap().clone();
        wrong_path.auth[3][0] ^= 1;
        assert!(
            attempt(&fors, Some(&wrong_path)).is_err(),
            "a wrong path, caught by verification"
        );
        let uncached = SignRequest {
            cache: None,
            ..request
        };
        assert!(finish(&TOY, &uncached, 2, &fors, xmss, false).is_err());
    }

    #[test]
    fn a_wrong_fors_node_is_caught_only_by_redundancy() {
        let (keys, cache) = toy();
        let request = SignRequest {
            keys: &keys,
            msg: b"capweir",
            opt_rand: None,
            cache: Some(&cache),
        };
        let expected = sign(&TOY, &keys, b"capweir", None, Some(&cache)).unwrap();
        let (fors, xmss) = parts_for(&TOY, &request, 2);
        let xmss = xmss.as_ref();
        let victim = fors.iter().position(|part| part.auth.is_empty()).unwrap();
        let mut faulty = fors.clone();
        faulty[victim].root[0] ^= 1;

        // Without redundancy the signature verifies, yet its WOTS+ key signed a wrong FORS public key.
        let signed = finish(&TOY, &request, 2, &faulty, xmss, false).unwrap();
        assert_ne!(signed, expected);
        assert!(verify(&TOY, &keys.public_key(), b"capweir", &signed));

        // With redundancy the two computations disagree and nothing is signed.
        let err = finish(
            &TOY,
            &request,
            2,
            &[fors.clone(), faulty].concat(),
            xmss,
            true,
        )
        .unwrap_err();
        assert!(err.contains("differ"), "{err}");
        assert!(
            finish(&TOY, &request, 2, &fors, xmss, true).is_err(),
            "one copy is not enough"
        );
        assert_eq!(
            finish(
                &TOY,
                &request,
                2,
                &[fors.clone(), fors].concat(),
                xmss,
                true
            )
            .unwrap(),
            expected
        );
        assert_eq!(
            sign_with(&TOY, &keys, b"capweir", None, Some(&cache), true).unwrap(),
            expected
        );
    }

    /// Parts built from a copy of the plan that a fault changed. Before parts carried the plan's tag and the revealed
    /// leaves were checked against them, a flipped leaf index inside the same subtree, or a flipped seed, gave a
    /// signature that verified while its WOTS+ key had signed a wrong FORS public key, redundant or not.
    #[test]
    fn parts_built_from_a_corrupted_plan_are_refused() {
        let (keys, cache) = toy();
        let request = SignRequest {
            keys: &keys,
            msg: b"capweir",
            opt_rand: None,
            cache: Some(&cache),
        };
        let clean = SignPlan::new(&TOY, &request, 2).unwrap();
        let clean_xmss = xmss_part(&TOY, &clean).unwrap();
        let clean_fors: Vec<ForsPart> = (0..clean.fors_tasks(&TOY))
            .map(|task| fors_part(&TOY, &clean, task).unwrap())
            .collect();
        // Byte offsets in the serialized plan: PK.seed, SK.seed, R, idx_leaf, then leaves[0] and leaves[3].
        for offset in [4, 20, 36, 60, 72, 84] {
            let mut bytes = clean.to_bytes();
            bytes[offset] ^= 1;
            let corrupted = SignPlan::from_bytes(&TOY, &bytes).unwrap();
            let fors: Vec<ForsPart> = (0..corrupted.fors_tasks(&TOY))
                .map(|task| fors_part(&TOY, &corrupted, task).unwrap())
                .collect();
            let xmss = xmss_part(&TOY, &corrupted).unwrap();
            for xmss in [&xmss, &clean_xmss] {
                assert!(
                    finish(&TOY, &request, 2, &fors, Some(xmss), false).is_err(),
                    "byte {offset}"
                );
                let twice = [fors.clone(), fors.clone()].concat();
                assert!(
                    finish(&TOY, &request, 2, &twice, Some(xmss), true).is_err(),
                    "byte {offset}, redundant"
                );
            }
            // One part from the corrupted copy among clean ones.
            let mut mixed = clean_fors.clone();
            let victim = mixed.iter().position(|part| part.auth.is_empty()).unwrap();
            mixed[victim] = fors[victim].clone();
            assert!(finish(&TOY, &request, 2, &mixed, Some(&clean_xmss), false).is_err());
        }
        assert!(finish(&TOY, &request, 2, &clean_fors, Some(&clean_xmss), false).is_ok());
    }

    #[test]
    fn a_target_part_that_does_not_lead_to_its_root_is_refused() {
        let (keys, cache) = toy();
        let request = SignRequest {
            keys: &keys,
            msg: b"capweir",
            opt_rand: None,
            cache: Some(&cache),
        };
        let (fors, xmss) = parts_for(&TOY, &request, 2);
        for flip in [
            |part: &mut ForsPart| part.root[3] ^= 1,
            |part: &mut ForsPart| part.auth[1][0] ^= 1,
        ] {
            let mut bad = fors.clone();
            let target = bad.iter().position(|part| !part.auth.is_empty()).unwrap();
            flip(&mut bad[target]);
            let err = finish(&TOY, &request, 2, &bad, xmss.as_ref(), false).unwrap_err();
            assert!(
                err.contains("does not lead from the revealed leaf"),
                "{err}"
            );
        }
    }

    #[test]
    fn plans_keep_the_secret_seed_out_of_debug_output() {
        let mut seed = [0u8; 48];
        seed[..16].fill(0xa1); // SK.seed
        seed[16..32].fill(0xb2); // SK.prf
        seed[32..].fill(0xc3); // PK.seed
        let (keys, cache) = keygen_with_cache(&TOY, &seed);
        let request = SignRequest {
            keys: &keys,
            msg: b"x",
            opt_rand: None,
            cache: cache.as_ref(),
        };
        let shown = format!("{:?}", SignPlan::new(&TOY, &request, 2).unwrap());
        assert!(!shown.contains(&format!("{:?}", keys.sk_seed)), "{shown}");
        assert!(shown.contains(&format!("{:?}", keys.pk_seed)), "{shown}");
    }

    #[test]
    fn key_generation_in_parts_matches_keygen() {
        let (keys, cache) = toy();
        let (pk_seed, sk_seed) = (node_at(&SEED, 2), node_at(&SEED, 0));
        let parts: Vec<NodesPart> = [(2, 4), (0, 1), (1, 2)]
            .iter()
            .map(|&(from, to)| cache_nodes(&TOY, &pk_seed, &sk_seed, from, to).unwrap())
            .collect();
        let (generated, generated_cache) = keygen_finish(&TOY, &SEED, &parts).unwrap();
        assert_eq!(generated.secret_key(), keys.secret_key());
        assert_eq!(generated_cache.to_bytes(), cache.to_bytes());
        assert_eq!(
            cache_finish(&TOY, &keys, &parts).unwrap().to_bytes(),
            cache.to_bytes()
        );

        assert!(
            keygen_finish(&TOY, &SEED, &parts[1..]).is_err(),
            "a missing range"
        );
        assert!(
            keygen_finish(&TOY, &SEED, &[parts.clone(), parts[..1].to_vec()].concat()).is_err(),
            "overlapping ranges"
        );
        let foreign = cache_nodes(&TOY, &[1u8; N], &sk_seed, 2, 4).unwrap();
        assert!(
            keygen_finish(&TOY, &SEED, &[foreign, parts[1].clone(), parts[2].clone()]).is_err(),
            "a range of another key"
        );
        let mut wrong = parts.clone();
        wrong[0].nodes[0][0] ^= 1;
        assert!(cache_finish(&TOY, &keys, &wrong).is_err());
        assert!(cache_nodes(&TOY, &pk_seed, &sk_seed, 3, 5).is_err());
        assert!(cache_nodes(&TOY, &pk_seed, &sk_seed, 2, 2).is_err());
        assert!(cache_nodes(&SHA2_128S, &pk_seed, &sk_seed, 0, 1).is_err());
    }
}
