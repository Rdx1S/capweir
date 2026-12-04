//! WebAssembly interface to the SLH-DSA-SHA2-128-24 signer, for the SDK's Web Workers (`sdk/src/compact`).
//!
//! The module imports nothing: no wasm-bindgen, no WASI. The host copies each input into memory it gets from
//! `alloc_buffer`, calls an operation, and reads the output (or an error message) at `output_ptr`/`output_len`.
//! Every operation returns 0 on success and 1 on error. `free_buffer` wipes a buffer before freeing it and every
//! call wipes the previous output. That is hygiene, not a guarantee: copies of SK.seed that the signer makes on its
//! own stack and heap are not wiped, nor are the host's (a worker clones each plan it receives).
//!
//! Safety, for every `unsafe extern "C"` function: each pointer and length pair must describe readable memory of
//! this module, as `alloc_buffer` returns it, or have a length of 0.

#![allow(clippy::missing_safety_doc, clippy::too_many_arguments)]

use slh_dsa_tool::parts::{self, NodesPart, Part, SignPlan, SignRequest};
use slh_dsa_tool::{Keys, Node, Params, TreeCache, N, SHA2_128_24};
use std::alloc::{alloc, dealloc, Layout};
use std::cell::RefCell;

const P: &Params = &SHA2_128_24;

thread_local! {
    static OUTPUT: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

/// Version of this interface; the SDK refuses a module with another. 2: parts carry the tag of their plan.
#[no_mangle]
pub extern "C" fn abi_version() -> u32 {
    2
}

#[no_mangle]
pub extern "C" fn alloc_buffer(len: usize) -> *mut u8 {
    match Layout::from_size_align(len.max(1), 1) {
        Ok(layout) => unsafe { alloc(layout) },
        Err(_) => std::ptr::null_mut(),
    }
}

#[no_mangle]
pub unsafe extern "C" fn free_buffer(ptr: *mut u8, len: usize) {
    if !ptr.is_null() {
        std::ptr::write_bytes(ptr, 0, len);
        dealloc(ptr, Layout::from_size_align_unchecked(len.max(1), 1));
    }
}

#[no_mangle]
pub extern "C" fn output_ptr() -> *const u8 {
    OUTPUT.with(|out| out.borrow().as_ptr())
}

#[no_mangle]
pub extern "C" fn output_len() -> usize {
    OUTPUT.with(|out| out.borrow().len())
}

/// Wipes the previous output and stores this one: 0 with the bytes, or 1 with the error message.
fn respond(result: Result<Vec<u8>, String>) -> u32 {
    OUTPUT.with(|out| {
        let mut out = out.borrow_mut();
        out.fill(0);
        let (bytes, status) = match result {
            Ok(bytes) => (bytes, 0),
            Err(message) => (message.into_bytes(), 1),
        };
        *out = bytes;
        status
    })
}

unsafe fn input<'a>(ptr: *const u8, len: usize) -> &'a [u8] {
    if len == 0 {
        &[]
    } else {
        std::slice::from_raw_parts(ptr, len)
    }
}

fn secret_key(bytes: &[u8]) -> Result<Keys, String> {
    Keys::from_secret_key(bytes).ok_or_else(|| format!("the secret key must be {} bytes", 4 * N))
}

/// No bytes sign deterministically; 16 bytes are opt_rand.
fn opt_rand(bytes: &[u8]) -> Result<Option<Node>, String> {
    match bytes.len() {
        0 => Ok(None),
        _ => node(bytes, "opt_rand").map(Some),
    }
}

fn node(bytes: &[u8], what: &str) -> Result<Node, String> {
    bytes
        .try_into()
        .map_err(|_| format!("{what} must be {N} bytes, got {}", bytes.len()))
}

fn nodes_parts(bytes: &[u8]) -> Result<Vec<NodesPart>, String> {
    Part::parse_all(bytes)?
        .into_iter()
        .map(|part| match part {
            Part::Nodes(nodes) => Ok(nodes),
            _ => Err("expected tree cache parts".to_string()),
        })
        .collect()
}

/// Plans a signature of `msg` with the 64-byte secret key, 16 bytes of opt_rand (none for a deterministic
/// signature) and the key's 16 KiB tree cache, which is checked against the key. Outputs the plan, which holds
/// SK.seed.
#[no_mangle]
pub unsafe extern "C" fn sign_plan(
    sk: *const u8,
    sk_len: usize,
    msg: *const u8,
    msg_len: usize,
    rand: *const u8,
    rand_len: usize,
    cache: *const u8,
    cache_len: usize,
    split: u32,
) -> u32 {
    respond((|| {
        let keys = secret_key(input(sk, sk_len))?;
        let opt_rand = opt_rand(input(rand, rand_len))?;
        let cache = TreeCache::from_bytes(P, &keys.public_key(), input(cache, cache_len))?;
        let request = SignRequest {
            keys: &keys,
            msg: input(msg, msg_len),
            opt_rand: opt_rand.as_ref(),
            cache: Some(&cache),
        };
        Ok(SignPlan::new(P, &request, split)?.to_bytes())
    })())
}

/// Builds FORS part `task` of a plan: one subtree, 2^(24 - split) leaves, tagged with the plan's hash.
#[no_mangle]
pub unsafe extern "C" fn fors_part(plan: *const u8, plan_len: usize, task: u32) -> u32 {
    respond((|| {
        let plan = SignPlan::from_bytes(P, input(plan, plan_len))?;
        Ok(Part::Fors(parts::fors_part(P, &plan, task)?).to_bytes())
    })())
}

/// Builds the XMSS part of a plan: the path under the signing leaf, 4,096 WOTS+ public keys.
#[no_mangle]
pub unsafe extern "C" fn xmss_part(plan: *const u8, plan_len: usize) -> u32 {
    respond((|| {
        let plan = SignPlan::from_bytes(P, input(plan, plan_len))?;
        Ok(Part::Xmss(parts::xmss_part(P, &plan)?).to_bytes())
    })())
}

/// Finishes a signature from the inputs of `sign_plan` and the concatenated parts. With `redundant` (1), every FORS
/// part must be there twice, identical. Outputs the signature, verified against the key.
#[no_mangle]
pub unsafe extern "C" fn sign_finish(
    sk: *const u8,
    sk_len: usize,
    msg: *const u8,
    msg_len: usize,
    rand: *const u8,
    rand_len: usize,
    cache: *const u8,
    cache_len: usize,
    parts_ptr: *const u8,
    parts_len: usize,
    split: u32,
    redundant: u32,
) -> u32 {
    respond((|| {
        let keys = secret_key(input(sk, sk_len))?;
        let opt_rand = opt_rand(input(rand, rand_len))?;
        let cache = TreeCache::from_bytes(P, &keys.public_key(), input(cache, cache_len))?;
        let (mut fors, mut xmss) = (Vec::new(), None);
        for part in Part::parse_all(input(parts_ptr, parts_len))? {
            match part {
                Part::Fors(part) => fors.push(part),
                Part::Xmss(part) if xmss.is_none() => xmss = Some(part),
                _ => return Err("expected FORS parts and one XMSS part".into()),
            }
        }
        let request = SignRequest {
            keys: &keys,
            msg: input(msg, msg_len),
            opt_rand: opt_rand.as_ref(),
            cache: Some(&cache),
        };
        parts::finish(P, &request, split, &fors, xmss.as_ref(), redundant != 0)
    })())
}

/// Builds tree cache nodes `from..to` for the key with these 16-byte PK.seed and SK.seed.
#[no_mangle]
pub unsafe extern "C" fn cache_nodes(
    pk_seed: *const u8,
    pk_seed_len: usize,
    sk_seed: *const u8,
    sk_seed_len: usize,
    from: u32,
    to: u32,
) -> u32 {
    respond((|| {
        let pk_seed = node(input(pk_seed, pk_seed_len), "PK.seed")?;
        let sk_seed = node(input(sk_seed, sk_seed_len), "SK.seed")?;
        Ok(Part::Nodes(parts::cache_nodes(P, &pk_seed, &sk_seed, from, to)?).to_bytes())
    })())
}

/// The key of a 48-byte seed (SK.seed || SK.prf || PK.seed) from its tree cache nodes. Outputs the public key (32
/// bytes), the secret key (64) and the tree cache (16 KiB).
#[no_mangle]
pub unsafe extern "C" fn keygen_finish(
    seed: *const u8,
    seed_len: usize,
    parts_ptr: *const u8,
    parts_len: usize,
) -> u32 {
    respond((|| {
        let seed: &[u8; 3 * N] = input(seed, seed_len)
            .try_into()
            .map_err(|_| format!("the seed must be {} bytes", 3 * N))?;
        let (keys, cache) =
            parts::keygen_finish(P, seed, &nodes_parts(input(parts_ptr, parts_len))?)?;
        let mut out = keys.public_key().to_vec();
        out.extend_from_slice(&keys.secret_key());
        out.extend(cache.to_bytes());
        Ok(out)
    })())
}

/// The tree cache of a 64-byte secret key from its nodes, checked against the key's public key.
#[no_mangle]
pub unsafe extern "C" fn cache_finish(
    sk: *const u8,
    sk_len: usize,
    parts_ptr: *const u8,
    parts_len: usize,
) -> u32 {
    respond((|| {
        let keys = secret_key(input(sk, sk_len))?;
        Ok(parts::cache_finish(P, &keys, &nodes_parts(input(parts_ptr, parts_len))?)?.to_bytes())
    })())
}

/// Checks that a tree cache belongs to a public key: no output, or the reason it does not.
#[no_mangle]
pub unsafe extern "C" fn cache_check(
    pk: *const u8,
    pk_len: usize,
    cache: *const u8,
    cache_len: usize,
) -> u32 {
    respond(
        TreeCache::from_bytes(P, input(pk, pk_len), input(cache, cache_len)).map(|_| Vec::new()),
    )
}

/// Verifies a signature in pure mode with an empty context. Outputs one byte: 1 if the signature is valid.
#[no_mangle]
pub unsafe extern "C" fn verify(
    pk: *const u8,
    pk_len: usize,
    msg: *const u8,
    msg_len: usize,
    sig: *const u8,
    sig_len: usize,
) -> u32 {
    let valid = slh_dsa_tool::verify(
        P,
        input(pk, pk_len),
        input(msg, msg_len),
        input(sig, sig_len),
    );
    respond(Ok(vec![valid as u8]))
}
