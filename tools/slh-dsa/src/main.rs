//! Command-line signer. Prints results on stdout and timings on stderr.

use slh_dsa_tool::{keygen, sign, verify, Keys, Params, N};
use std::io::Read;
use std::time::Instant;

const USAGE: &str = "usage:
  slhdsa keygen <set> <seed> [json | abi]          seed: 48 bytes (SK.seed || SK.prf || PK.seed)
  slhdsa sign   <set> <secret key | seed> <message> [det | <opt_rand>]
  slhdsa verify <set> <public key> <message> <signature>
sets: sha2-128s, sha2-128-24. Values are hex, 0x optional. The secret key is the 64-byte
SK.seed || SK.prf || PK.seed || PK.root that keygen prints; a seed makes sign run keygen first.
Signing is hedged with 16 random bytes unless `det` (opt_rand = PK.seed) or an explicit opt_rand is given.";

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Err(err) = run(&args) {
        eprintln!("error: {err}\n\n{USAGE}");
        std::process::exit(2);
    }
}

fn run(args: &[String]) -> Result<(), String> {
    let command = args.first().ok_or("missing command")?;
    let set = args.get(1).ok_or("missing parameter set")?;
    let p = Params::by_name(set).ok_or_else(|| format!("unknown parameter set `{set}`"))?;
    let started = Instant::now();
    match command.as_str() {
        "keygen" => {
            let keys = keygen(&p, &seed(&hex(args.get(2), "seed")?)?);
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
        "sign" => {
            let key = hex(args.get(2), "secret key")?;
            let keys = match key.len() {
                n if n == 4 * N => Keys::from_secret_key(&key).ok_or("bad secret key")?,
                n if n == 3 * N => keygen(&p, &seed(&key)?),
                n => {
                    return Err(format!(
                        "secret key must be 64 bytes (or a 48-byte seed), got {n}"
                    ))
                }
            };
            let message = hex(args.get(3), "message")?;
            let opt_rand = match args.get(4).map(String::as_str) {
                Some("det") => None,
                Some(value) => Some(node(&hex(Some(&value.to_string()), "opt_rand")?)?),
                None => Some(random_node()?),
            };
            let sig = sign(&p, &keys, &message, opt_rand.as_ref());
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
