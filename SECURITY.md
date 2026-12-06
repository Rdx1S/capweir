# Security policy

Capweir is a research prototype that guards money. The contracts are **not audited**: use them on testnets, never
with real funds.

## Reporting a vulnerability

Report it privately, through GitHub:
**[Security, Report a vulnerability](https://github.com/Rdx1S/capweir/security/advisories/new)**. Only the
maintainers can read the report. Please do not open a public issue, pull request or discussion about it.

A useful report says:

- what an attacker can do, and what they need first (a key, a role, a position, a malicious merchant);
- which component and which commit it affects;
- how to reproduce it, ideally as a Foundry test or a script;
- the fix you would suggest, if you have one.

We will acknowledge the report as soon as we can, normally within a week, and keep you informed while we work on it.
Unless you ask us not to, we will credit you in the advisory. There is no bug bounty yet.

## Scope

In scope:

- the contracts in [`contracts/src`](contracts/src): PQOwner, the SLH-DSA verifiers, PocketModule,
  EscapeHatchModule, PQGuard and VaultSetup;
- the signers: the SDK in [`sdk/`](sdk), with its WebAssembly signer, the passkey root key and the x402 pocket
  guard, and the Rust signer in [`tools/slh-dsa`](tools/slh-dsa);
- the keeper in [`keeper/`](keeper), wherever it could move funds or miss an event it should report.

Out of scope:

- the demo in [`demo/`](demo), which runs with throwaway testnet keys, and the compatibility harness in
  [`compat/`](compat);
- flaws in the projects Capweir builds on (Safe, OpenZeppelin, noble-post-quantum, x402): report those upstream,
  and tell us if they affect Capweir;
- the limitations already documented in [docs/architecture.md](docs/architecture.md#known-limitations).

## Supported versions

Only the `main` branch. There is no release with security support yet.
