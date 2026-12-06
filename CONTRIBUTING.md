# Contributing to Capweir

Thank you for helping. Capweir guards money, so a change is welcome when it comes with the evidence that it is right:
tests that pin what it does, and a clear account of what it changes.

**Found a vulnerability?** Do not open an issue: report it privately, as [SECURITY.md](SECURITY.md) describes.

## Before you start

For anything bigger than a small fix, open an issue first and say what you want to change and why. Changes to the
contracts' authority model (who can move, freeze, configure or migrate what) need that discussion before any code.

## Setting up

You need [Foundry](https://getfoundry.sh) 1.x, Node.js 22.18 or newer, and, for the Rust signer and its WebAssembly
build, a stable Rust toolchain.

```sh
git clone --recursive https://github.com/Rdx1S/capweir.git && cd capweir
(cd sdk && npm install) && (cd keeper && npm install) && (cd demo && npm install)
(cd contracts && forge build)
(cd tools/slh-dsa && cargo build --release)   # optional: the compact-set Safe test needs it
```

The Foundry tests sign with real SLH-DSA keys through the SDK (`vm.ffi`), so the SDK's packages must be installed
before `forge test`.

## Checking a change

Run the suites of everything you touched; CI runs all of them except compat/ on every pull request.

| Component | Commands |
|---|---|
| Contracts | `forge fmt --check`, `forge test`, `scripts/test-safe-1.5.0.sh` (the same suite on Safe v1.5.0) |
| SDK | `npm run typecheck`, `npm test` (a browser test runs if Chrome is installed) |
| Keeper | `npm run typecheck`, `npm test` (needs anvil and `forge build`) |
| Demo | `npm run typecheck`, `npm test` |
| Rust signer | `cargo test --release` in `tools/slh-dsa` |
| Packed SDK | `npm install && npm run browsers && npm test` in `compat/`, when the SDK's build or exports change |

## What we look for

- **A test that fails without the change.** Before you push, take the fix out and watch the new test fail.
- **A refusal test must fail for the reason it names.** Expect the exact error, and add a case that goes through.
  Safe v1.4.1 reports every inner failure as GS013, so test a module's refusal by calling it as the Safe
  (`vm.prank(address(safe))`), not only through `execTransaction`.
- **Both Safe versions.** A contract change must pass on Safe v1.4.1 and on v1.5.0.
- **The numbers in the docs.** If a contract changes size or gas, measure again: the gas table in the README, and the
  demo's first-run budget (`RUN_GAS` and `RUN_CALLDATA_BYTES` in `demo/src/config.ts`).
- **Names that describe the code.** Contracts, functions and variables say what they do (`PQOwner`,
  `PocketModule`, `PQGuard`); the product name appears only in docs and package names.
- **Style.** Solidity follows `forge fmt`. TypeScript follows the code around it: two-space indents, single quotes,
  lines of up to 120 characters.

## Commits and pull requests

Commit messages follow [Conventional Commits](https://www.conventionalcommits.org) with the component as the scope,
for example `fix(sdk): …`, `feat(contracts): …`, `test(keeper): …` or `docs: …`. A pull request says what changes
and why, how it was tested, and what it does not cover.

## License

Capweir is licensed under [Apache-2.0](LICENSE). By contributing, you agree that your contribution is licensed
under the same terms (section 5 of the license).
