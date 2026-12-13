# Architecture and threat model

## Goals

1. Let AI agents pay and act on-chain without holding any key to the treasury.
2. Make the treasury's root of trust post-quantum today, without moving funds to a new address.
3. Stay compatible with the tools institutions already use: an unmodified Safe, hardware wallets, any payment client.

## Components

### SLH-DSA verifiers

Both verify pure-mode SLH-DSA with an empty context over a 32-byte message, `M' = 0x00 || 0x00 || message`, with
every tweakable hash on the SHA-256 precompile. The scheme is hash-based only, the most conservative post-quantum
assumption available. Public keys are 32 bytes in both sets.

`contracts/scripts/gen-verifiers.mts` writes both as one assembly block each, with every Merkle level written out,
WOTS+ chains in written-out groups, and fixed memory. The precompile is the only work that has to happen: a call
costs 100 gas and a hash of one F or H input 108, and the rest is kept to what addresses the next hash. Each hash
leaves its output where the next one reads it, and no value is masked that a hash reads only in part. A hash that
fails makes verification revert, and so does a chain whose address 0x02 holds no precompile: a call there reaches an
account without code, which succeeds, returns nothing and leaves the outputs as they were. CI checks that the
committed verifiers are what the generator writes. The price is size: deployment costs 3.5M gas for the
128s verifier and 1.9M for the compact one, once per chain, since PQOwners share a verifier.

| | `SlhDsaSha2_128sVerifier` | `SlhDsaSha2_128_24Verifier` |
|---|---|---|
| Standard | FIPS 205 | NIST SP 800-230, initial public draft (April 2026) |
| Parameters | h = 63, d = 7, a = 12, k = 14, w = 16 | h = 22, d = 1, a = 24, k = 6, w = 4 |
| Signatures per key | 2^64 (unlimited in practice) | at most 2^24 |
| Signature | 7,856 bytes | 3,856 bytes |
| Verification | ~593k gas on average (549k–653k) | ~92k gas on average (89k–96k) |
| Signing | ~1 s in JavaScript (noble), any FIPS 205 implementation or HSM | ~4 s once per key; ~0.9 s per signature with the key's 16 KiB tree cache, ~5 s without (Rust, 10 cores) |

A PQOwner reaches its verifier through the `IPQVerifier` interface and holds a 32-byte public key, so the final
SP 800-230 sets can be added as a new verifier and a new PQOwner, which a Safe transaction swaps in, without
touching account logic. leanSPHINCS signs 36-byte messages with 36-byte keys, so it would need an adapter and an
owner contract that holds such a key.

### PQOwner

An ERC-1271 contract holding one public key. It answers both `isValidSignature(bytes32,bytes)` (Safe >= 1.5.0, most
protocols) and the legacy `isValidSignature(bytes,bytes)` (Safe <= 1.4.1). The key signs
`keccak256(abi.encode(keccak256("PQOwner.v1"), chainId, pqOwner, hash))`, so a signature cannot be replayed through
another PQOwner that holds the same key. The key is immutable; rotating it means swapping the owner through the Safe.

### Hybrid Safe

Owners `{ECDSA key, PQOwner}`, threshold 2. Every Safe transaction (configuration, unfreezing, large transfers)
needs both signatures. Security is the stronger of the two keys against each attacker:

| Attacker | Has | Can do |
|---|---|---|
| Classical thief | one key | with the ECDSA key, nothing on the Safe; with the PQ key or the backup, start a timelocked migration or recovery, which the owner cancels with both keys (the keeper alerts); with any guardian key, freeze pockets |
| Classical thief | both keys | everything (the root is compromised) |
| Quantum attacker | ECDSA key derived from its public key | nothing on the Safe; can freeze pockets (denial of service only); if agent hot keys are ECDSA, spend from the pockets like a compromised agent, their balances plus `cap` per new window, until a guardian freezes them |
| Compromised agent (server breach, prompt injection) | its pocket key | spend the pocket's balance plus `cap` per new window until frozen: up to `2 × cap` at once, then `cap` per period |
| Compromised keeper | its gas key or its server | stop refills and alerts (liveness only); move nothing beyond what anyone's refill moves |

A treasury multisig adds ECDSA owners, for example three of them and the PQOwner with threshold 3. Without PQGuard
a quantum attacker who derives the three ECDSA keys meets the threshold; with PQGuard every Safe transaction must
count the PQOwner's signature among the signatures the Safe checks, so the table above holds for it as well.

### PQGuard

A Safe transaction guard. Safe calls it after checking the first `threshold` signatures; it accepts the
transaction if one of them is the PQOwner's contract signature (v = 0), which the Safe has just verified through
ERC-1271. The PQOwner is the one the vault's EscapeHatchModule names, so rotating the key changes one place: after
each Safe transaction the guard checks that this PQOwner is still an owner, and a rotation must swap the owner and
repoint the escape hatch in the same batch. Removing the guard is a Safe transaction, so it needs the PQ key too.

Two paths never reach a transaction guard. Safe's fallback handlers answer ERC-1271 checks made in the vault's name
(permits, token authorizations such as USDC's transferWithAuthorization, Permit2, orders) with any `threshold`
owners; and modules move funds with no owner signature at all. So after each Safe transaction the guard also
requires the vault to have no fallback handler, and a PQOwner that can sign: a contract, not an account with an
EIP-7702 delegation, which an ECDSA key controls. VaultSetup refuses a guard bound to another escape hatch, a
fallback handler next to the guard, and such a PQOwner. A Safe that installs the guard later must remove its handler
in the same transaction, since the handler keeps signing until then. Modules besides PocketModule and
EscapeHatchModule bypass the guard; enabling one is a Safe transaction, so a new vault cannot gain one without the
PQ key, and the keeper keeps warning about any it finds.

### PocketModule

A pocket is `(agent, token, cap, period)`. `refill` is permissionless and tops the pocket up to `cap`, moving
`cap - pocketBalance`, at most once per window: a window opens with a top-up and lasts `period`, and until it ends
no refill moves anything. So:

- the pocket never holds more than `cap` after a refill;
- the agent can spend at most `cap` per window, the balance it carried in and the top-up together, so the Safe never
  sends more than `cap` per window and its top-ups land at least a period apart;
- no span shorter than a period lets more than `2 × cap` leave the pocket;
- a refill that moves nothing changes no state, so nobody can grief the window.

These bounds hold between configuration changes: `setPocket`, a Safe transaction, starts a fresh window.

Why the budget is a balance and not a signature policy: x402's exact scheme pays with an EIP-3009 authorization. For
a smart-account payer the token checks it through ERC-1271, which is a `view` call, so a signature policy cannot
record cumulative spending. A separate pocket enforces the budget for every client without adapters.

The bound holds whatever the agent does with the pocket, DeFi included: it can lose what the pocket received and no
more. It bounds the loss, not the behavior; restricting what the agent may call is a policy on the pocket account
itself. Agents that must manage assets that stay in the Safe, such as its lending or LP positions, cannot work
through a pocket at all: that needs call-level policies with value-at-risk limits (roadmap item 2).

Freezing: the Safe, any guardian (directly or by EIP-712 signature, which works for ERC-1271 guardians such as a
PQOwner), or the pocket's own agent. Unfreezing goes through the Safe only and bumps a nonce that invalidates
outstanding freeze signatures.

Relaying: a freeze signature names the Safe, the current freeze nonce and a deadline, so it dies at the next
unfreeze or at its deadline; before then, replaying it only repeats a freeze. An escape-hatch signature is consumed
by its initiation (nonce) and also carries a deadline, and so is a recovery signature. A relayer simulates each call (`eth_call`) before sending it
and skips a freeze when the vault is already frozen, so invalid, expired or replayed signatures cost it an RPC
request, not gas. The keeper relays this way.

### EscapeHatchModule

- `initiate`: post-quantum signature only, relayable, starts a delay of at least one day.
- `cancel`: Safe transaction, so both keys.
- `execute`: anyone after the delay, for one more delay; removes every owner except the PQOwner and sets the
  threshold to 1. Not executed in that window, the migration lapses and must be started again, so a start that
  could not run (the module disabled, a guard in its way) never runs more than one delay after it became ready.
- `configure`: Safe transaction; also consumes every start signed for the old configuration and never relayed.

A quantum attacker cannot start or cancel the migration. A classical thief who copied the PQ key can start it;
the keeper alerts on `Initiated` and reminds until the delay ends, and the owner cancels with both keys and rotates
the PQ key.

The same module recovers from a lost PQ key, which would otherwise lock the vault: with threshold 2 of {ECDSA,
PQOwner}, or with PQGuard, every Safe transaction needs it, and so does the escape hatch.

- `setBackup`: Safe transaction; names a backup PQOwner that is not an owner of the Safe, or none. As a sanity check
  it must answer both ERC-1271 forms (Safe 1.4.1 calls one, 1.5.0 the other) and refuse an empty signature. That
  does not prove it is post-quantum or can sign at all: before relying on a backup, have its key sign a test message
  and check it with `isValidSignature` in an `eth_call`. Its key approves no transaction, so it stays offline (paper, a hardware token, an air-gapped machine with
  `tools/slh-dsa`), and its PQOwner may use another verifier or parameter set, so that one fault does not lock both
  keys. Naming a backup, even the same one again, consumes the recovery starts signed before.
- `initiateRecovery`: the backup key's signature over Recover(safe, nonce, deadline), relayable, starts the same
  delay.
- `cancelRecovery`: Safe transaction, so both keys. `setBackup` and `configure` also clear a pending recovery.
- `executeRecovery`: anyone after the delay, for one more delay, unless a migration is pending; swaps the PQOwner
  for the backup among the owners and in the module's config, which PQGuard reads, and empties the backup slot.

The escape hatch comes first: a recovery does not run while a migration is pending, and a migration that runs drops
a pending recovery. An owner who lost the ECDSA key escapes with the PQ key even if a thief copied the backup and
started a recovery first, provided the escape starts within the delay of `RecoveryInitiated`, which the keeper
alerts on. A thief holding the PQ key wins as before, backup or not. The backup helps when the PQ key is lost and
nobody else holds it.

The backup can only take the PQ key's place, so the vault still needs ECDSA and a PQ key day to day. A quantum
attacker cannot start or cancel a recovery. A thief who copied the backup can start one; the keeper alerts on
`RecoveryInitiated`, and an owner holding both day-to-day keys cancels it and names a new backup. With both
day-to-day keys lost, the backup recovers and then starts the escape hatch: two delays to PQ-only ownership. After a
recovery the module knows nothing of the pockets' guardians: if the lost key was a guardian, revoke it, make the new
PQOwner one if the vault should keep a relayable post-quantum brake, and name a new backup.

### Keeper

An off-chain service (`keeper/`) with a gas key and no authority. It refills pockets once a refill is worth a
transaction (`minRefill`, 25% of the cap by default) and right after a window resets, which makes short windows
practical. It turns module and Safe events into alerts, and reads each vault's state at the same block: that
catches changes whose events were lost (owners, modules, guards, fallback handler, pockets, brakes) and what no
event shows: a pending migration or recovery (reminders until it can run), an escape hatch that can no longer run,
a vault that cannot fund its pockets, a failing refill. It relays freeze, escape-hatch and recovery signatures as
described above, and
re-sends a transaction that is not mined at higher fees, brakes first. Each vault has its own cursor in a state
file, so a restarted keeper reports what it missed, once. A stopped or compromised keeper only stops refills and
alerts, so its `/health` endpoint should be watched from elsewhere.

## Design decisions

- **No ZK compression of single signatures.** A post-quantum proof (STARK) is 128-512 KB and costs millions of gas
  (EIP-8288 motivation), more than verifying the signature directly. A SNARK wrapper (Groth16, KZG) is small but
  breaks under a quantum computer, which defeats the purpose. Aggregation only pays off at mempool scale; draft
  EIP-8288 proposes it at the protocol level.
- **Two parameter sets behind one interface.** FIPS 205 128s is standardized, has no practical signature limit and
  works with existing signers and HSMs. The SP 800-230 draft set cuts a root transaction from ~0.8M to ~230k gas
  and halves calldata, for a hard limit of 2^24 signatures per key and slower signing. A vault root signs a few
  times a day at most: 2^24 signatures last 46 years at 1,000 a day and about 4,600 years at 10 a day. The set fits
  roots that sign rarely and never fits keys that sign per payment.
- **Asymmetric authority.** Reducing power (freezing) takes one key; increasing it (configuring, unfreezing) takes
  both.

## Known limitations

- **Multisigs with several ECDSA owners.** If the threshold can be met by ECDSA owners alone, a quantum attacker
  who derives their keys meets it. PQGuard closes this: install it (VaultSetup does, given its address) and every
  Safe transaction must count the PQOwner's signature. Module transactions are not guarded, by design: refills move
  at most a window's cap and the escape hatch needs the PQ key. Until the escape hatch names a PQOwner the guard
  lets transactions through rather than lock the Safe, and the keeper warns while ECDSA owners can meet the
  threshold on their own, or while a fallback handler or another module acts around the guard.
- **Passkey root keys.** `createPasskeyRootKey` derives the root key from a passkey's PRF output, a symmetric
  secret that quantum computers do not break, so nothing secret is stored. The secret is only as private as the
  passkey:
  - Most platform passkeys (iCloud Keychain, Google Password Manager, password managers) are synced, and their sync
    and account recovery use classical public-key cryptography. `backupEligible` on the root key says whether the
    passkey can be synced, and `deviceBound: true` refuses such passkeys, leaving security keys.
  - Signing in with a phone (hybrid transport) or a USB, NFC or BLE security key carries the PRF output over a
    channel keyed by ECDH P-256, which a quantum attacker who recorded it could open later.
  - Each unlock hands the seed itself to the page's JavaScript. Any script on an origin the passkey's rpId covers
    can ask for it behind the usual prompt: cross-site scripting, a third-party script, a subdomain. Unlock root
    keys on a dedicated signing origin with a strict Content Security Policy, no third-party scripts and the
    narrowest rpId.
  - JavaScript cannot promise to wipe memory: `fill(0)` clears the caller's copy, while the signer's working copies
    in its workers are left to the garbage collector.

  A lost credential id or tree cache is not a lost key: `recoverPasskeyRootKey` lets the user pick the passkey and
  rebuilds both from the public key on chain (about 16 s), and the derivation is documented in `passkey.ts` so a
  native CTAP2 tool can recover the seed from a security key. Losing the passkey itself loses the key: name a backup
  key for a vault's root (see EscapeHatchModule), or keep the seed backed up offline.
- **A backup key for liveness.** Every Safe transaction needs the PQ key, and so does the escape hatch. Without a
  backup key, losing it, or a verifier that stops working, leaves the vault with what is already in its pockets.
  With one, a recovery takes the escape hatch's delay, during which the vault is as stuck as before; the guard
  accepts only the escape hatch's PQOwner, never the backup directly. A leaked backup can start a recovery that an
  owner holding both day-to-day keys cancels, and that loses to an escape started within the delay; with one of
  those keys lost, the owner must still treat it as a key to replace, like a leaked PQ key.
- **Signatures beyond the threshold.** The Safe checks the first `threshold` signatures in owner order, so tooling
  that sends every confirmation it has can leave the PQOwner's out of them. Pack exactly `threshold` with the
  PQOwner in (`packSafeSignatures(sigs, { threshold, required: pqOwner })` in the SDK). PQGuard, like the rest of
  the contracts, is tested on Safe 1.4.1 and 1.5.0.
- **Window bursts.** Windows roll from the first refill after expiry, so up to `2 × cap` can leave in a short time
  around a window boundary: what the pocket already holds plus the next window's top-up. This is not a double
  spend, and a token bucket alone would not remove it (a full pocket plus a full bucket is still `2 × cap`). What
  shrinks it is a shorter period with a proportionally smaller cap: an hourly cap of 1/24 of the daily budget
  limits the burst to 1/12 of a day's budget. The keeper's refills at each window boundary make that practical.
  The balance a pocket carries into a window counts against that window's allowance: counting top-ups alone, a
  pocket that entered a window full could also take the rest of that window's allowance, nearly `3 × cap` around
  one boundary.
- **Hot keys are classical.** Agent pocket keys are ordinary keys; the loss is bounded by the pocket, not prevented.
- **L2 posture.** On an L2 the vault is only as post-quantum as the L2's proof system and admin keys.
- **Signer ergonomics.** SLH-DSA-SHA2-128s signing takes about a second in JavaScript and signatures are 7.9 KB.
  The compact set signs in about 0.9 s natively (`tools/slh-dsa`, with the key's tree cache) and in about 4 s in a
  browser or in Node through the SDK's WebAssembly signer on 10 workers, since WebAssembly has no SHA
  instructions; a key takes about 16 s to generate there, once. Hardware wallets do not sign SLH-DSA Ethereum
  transactions yet, so the PQ key should live offline and be used rarely.
- **Faults while signing.** Every signature is verified before it is released, but verification cannot see a fault
  inside a FORS tree, and such a signature leaks one-time key material once the same leaf signs again. Signers on
  hardware where faults can be induced (or without ECC memory) should build the FORS trees twice: `--redundant`
  in the Rust signer, `redundant: true` in the SDK, at twice the signing time.
- **Draft parameters.** SP 800-230 is still an initial public draft (comments closed June 12, 2026; no final
  version as of December 2026). The compact set may change before it is final, and a vault would then move to a new
  PQOwner through the Safe. NIST does not approve these sets for general-purpose use and requires users to make
  sure a key never exceeds 2^24 signatures. That cannot be enforced on chain, because ERC-1271 checks are `view`
  calls and a signature can exist without ever being submitted: the signer's operator must count. The compact
  vectors come from our own signer, plus one from another project, SPHINCS-, which the verifier accepts and our
  signer reproduces byte for byte.
- **Not audited.**
