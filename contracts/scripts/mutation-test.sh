#!/bin/sh
# Mutation-tests one contract with slither-mutate (pipx install slither-analyzer). The tool changes the contract a
# line at a time (a revert in place of a statement, a statement commented out, an operator swapped) and runs the
# given suites on each change: a change they still pass, UNCAUGHT below, is behaviour that no test pins. Some are
# changes that cannot matter, such as `== 0` to `<= 0` on a length; the rest want a test.
#
# It works on a copy, since the tool rewrites the sources as it goes, and takes from half an hour to hours: a full
# run of the suites for every change that survives. A change that makes a loop endless runs until MUTATION_TIMEOUT
# seconds are up (900 unless set). Run one contract at a time, with the machine otherwise idle.
#
# Usage: scripts/mutation-test.sh <contract> <suites, as a forge --match-contract pattern>
#   scripts/mutation-test.sh PocketModule PocketModuleTest
#   scripts/mutation-test.sh PQGuard PQGuardTest
#   MUTATION_TIMEOUT=300 scripts/mutation-test.sh EscapeHatchModule 'EscapeHatchModuleTest|BackupRecoveryTest'
set -eu
if [ $# -ne 2 ]; then
  sed -n '2,14p' "$0" >&2
  exit 2
fi
if ! command -v slither-mutate >/dev/null; then
  echo "slither-mutate is not installed: pipx install slither-analyzer" >&2
  exit 1
fi
contracts=$(cd "$(dirname "$0")/.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp" 2>/dev/null || true' EXIT
# The tests sign through ../sdk and ../tools (vm.ffi), so the copy keeps that layout.
mkdir "$tmp/contracts"
(cd "$contracts" && tar -cf - --exclude ./out --exclude ./cache --exclude ./broadcast .) | tar -xf - -C "$tmp/contracts"
ln -s "$contracts/../sdk" "$tmp/sdk"
ln -s "$contracts/../tools" "$tmp/tools"
cd "$tmp/contracts"
slither-mutate . --contract-names "$1" --test-cmd "forge test --fail-fast --match-contract '$2'" \
  --timeout "${MUTATION_TIMEOUT:-900}" --ignore-dirs lib,test --output-dir "$tmp/mutants" -v 2>&1 |
  grep -E --line-buffered "UNCAUGHT|mutants: |Finished mutation"
