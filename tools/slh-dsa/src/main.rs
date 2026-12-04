//! Command-line signer. Prints results on stdout and timings on stderr.

use slh_dsa_tool::{keygen, keygen_with_cache, sign_with, verify, Keys, Params, TreeCache, N};
use std::io::Read;
use std::time::Instant;

const USAGE: &str = "usage:
  slhdsa keygen <set> <seed> [json | abi] [--cache <file>]   seed: 48 bytes (SK.seed || SK.prf || PK.seed)
  slhdsa cache  <set> <secret key | seed> <file>
  slhdsa sign   <set> <secret key | seed> <message> [det | <opt_rand>] [--cache <file>] [--redundant]
  slhdsa verify <set> <public key> <message> <signature>
sets: sha2-128s, sha2-128-24. Values are hex, 0x optional. The secret key is the 64-byte
SK.seed || SK.prf || PK.seed || PK.root that keygen prints; a seed makes sign run keygen first.
Signing is hedged with 16 random bytes unless `det` (opt_rand = PK.seed) or an explicit opt_rand is given.
--cache (sha2-128-24): the key's 16 KiB of public XMSS nodes. keygen and cache write the file, sign reads it
and then rebuilds only the FORS trees, about five times faster. The file is checked against the key.
--redundant: builds every FORS tree twice and signs only if both agree, at twice the FORS cost. The check
before release cannot see a fault inside a FORS tree; this can.";

fn main() {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let redundant = match args.iter().position(|a| a == "--redundant") {
        Some(i) => {
            args.remove(i);
            true
        }
        None => false,
    };
    let cache = match args.iter().position(|a| a == "--cache") {
        Some(i) if i + 1 < args.len() => {
            let path = args.remove(i + 1);
            args.remove(i);
            Some(path)
        }
        Some(_) => fail("--cache needs a file"),
        None => None,
    };
    if let Err(err) = run(&args, cache.as_deref(), redundant) {
        fail(&err);
    }
}

fn fail(err: &str) -> ! {
    eprintln!("error: {err}\n\n{USAGE}");
    std::process::exit(2);
}

fn run(args: &[String], cache: Option<&str>, redundant: bool) -> Result<(), String> {
    let command = args.first().ok_or("missing command")?;
    let set = args.get(1).ok_or("missing parameter set")?;
    let p = Params::by_name(set).ok_or_else(|| format!("unknown parameter set `{set}`"))?;
    let started = Instant::now();
    match command.as_str() {
        "keygen" => {
            let seed = seed(&hex(args.get(2), "seed")?)?;
            let keys = match cache {
                Some(path) => {
                    let (keys, tree) = keygen_with_cache(&p, &seed);
                    let tree = tree.ok_or_else(|| format!("{} has no tree to cache", p.name))?;
                    write_cache(path, &tree)?;
                    keys
                }
                None => keygen(&p, &seed),
            };
            match args.get(3).map(String::as_str) {
                None | Some("json") => println!(
                    "{{\"publicKey\":\"0x{}\",\"secretKey\":\"0x{}\"}}",
                    to_hex(&keys.public_key()),
                    to_hex(&keys.secret_key())
                ),
                // abi.encode(bytes32 publicKey, bytes secretKey), for Foundry's vm.ffi.
                Some("abi") => {
                    let mut out = keys.public_key().to_vec();
                    out.extend_from_slice(&word(64));
                    out.extend_from_slice(&word(4 * N as u64));
                    out.extend_from_slice(&keys.secret_key());
                    println!("0x{}", to_hex(&out));
                }
                Some(other) => {
                    return Err(format!("unknown keygen output `{other}` (json or abi)"))
                }
            }
        }
        "cache" => {
            let keys = secret_keys(&p, args.get(2))?;
            let path = args.get(3).ok_or("missing cache file")?;
            write_cache(path, &TreeCache::build(&p, &keys)?)?;
        }
        "sign" => {
            let keys = secret_keys(&p, args.get(2))?;
            let tree = match cache {
                Some(path) => {
                    let bytes = std::fs::read(path).map_err(|e| format!("{path}: {e}"))?;
                    Some(TreeCache::from_bytes(&p, &keys.public_key(), &bytes)?)
                }
                None => None,
            };
            let message = hex(args.get(3), "message")?;
            let opt_rand = match args.get(4).map(String::as_str) {
                Some("det") => None,
                Some(value) => Some(node(&hex(Some(&value.to_string()), "opt_rand")?)?),
                None => Some(random_node()?),
            };
            let sig = sign_with(
                &p,
                &keys,
                &message,
                opt_rand.as_ref(),
                tree.as_ref(),
                redundant,
            )?;
            println!("0x{}", to_hex(&sig));
        }
        "verify" => {
            let pk = hex(args.get(2), "public key")?;
            let message = hex(args.get(3), "message")?;
            let sig = hex(args.get(4), "signature")?;
            println!("{}", verify(&p, &pk, &message, &sig));
        }
        other => return Err(format!("unknown command `{other}`")),
    }
    eprintln!(
        "{} {} in {:.2}s",
        p.name,
        command,
        started.elapsed().as_secs_f64()
    );
    Ok(())
}

/// A 64-byte secret key, or a 48-byte seed that is expanded with keygen first.
fn secret_keys(p: &Params, value: Option<&String>) -> Result<Keys, String> {
    let key = hex(value, "secret key")?;
    match key.len() {
        n if n == 4 * N => Keys::from_secret_key(&key).ok_or_else(|| "bad secret key".into()),
        n if n == 3 * N => Ok(keygen(p, &seed(&key)?)),
        n => Err(format!(
            "secret key must be 64 bytes (or a 48-byte seed), got {n}"
        )),
    }
}

fn write_cache(path: &str, tree: &TreeCache) -> Result<(), String> {
    std::fs::write(path, tree.to_bytes()).map_err(|e| format!("{path}: {e}"))
}

fn hex(value: Option<&String>, what: &str) -> Result<Vec<u8>, String> {
    let s = value.ok_or_else(|| format!("missing {what}"))?;
    let s = s.strip_prefix("0x").unwrap_or(s);
    if s.len() % 2 != 0 {
        return Err(format!("{what}: odd number of hex digits"));
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|_| format!("{what}: not hex")))
        .collect()
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn word(value: u64) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[24..].copy_from_slice(&value.to_be_bytes());
    out
}

fn seed(bytes: &[u8]) -> Result<[u8; 3 * N], String> {
    bytes
        .try_into()
        .map_err(|_| format!("seed must be {} bytes, got {}", 3 * N, bytes.len()))
}

fn node(bytes: &[u8]) -> Result<[u8; N], String> {
    bytes
        .try_into()
        .map_err(|_| format!("opt_rand must be {N} bytes, got {}", bytes.len()))
}

fn random_node() -> Result<[u8; N], String> {
    let mut out = [0u8; N];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut out))
        .map_err(|e| format!("no randomness: {e}"))?;
    Ok(out)
}
