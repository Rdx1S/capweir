#!/bin/sh
# Mutation-tests one contract with slither-mutate (pipx install slither-analyzer). The tool changes the contract a
# line at a time (a revert in place of a statement, a statement commented out, an operator or a type swapped) and
# runs the given suites on each change: a change they still pass, UNCAUGHT below, is behaviour that no test pins.
# Some are changes that cannot matter, such as `== 0` to `<= 0` on a length; the rest want a test.
#
# What it does not try: a comparison of two addresses, a comparison inside `return a && b` (its change does not
# compile), any operator of a chain of || or && but the first, and anything in assembly.
# scripts/mutate-operators.mts covers those, so a contract is checked with both.
#
# It works on a copy, since the tool rewrites the sources as it goes, and takes from minutes to hours: a run of
# the suites for every change that survives the ones before. Give the suites cheapest first. A change that makes a
# loop endless runs until MUTATION_TIMEOUT seconds are up (900 unless set) and counts as caught. Run one contract
# at a time, with the machine otherwise idle.
#
# Usage: scripts/mutation-test.sh <contract> <suites>...
#   <suites>   forge --match-contract patterns, each run only if the ones before it passed
#
#   scripts/mutation-test.sh PocketModule PocketModuleTest
#   scripts/mutation-test.sh EscapeHatchModule EscapeHatchRulesTest 'EscapeHatchModuleTest|BackupRecoveryTest'
set -eu
if [ $# -lt 2 ]; then
  sed -n '2,20p' "$0" >&2
  exit 2
fi
if ! command -v slither-mutate >/dev/null; then
  echo "slither-mutate is not installed: pipx install slither-analyzer" >&2
  exit 1
fi
contract=$1
shift
tests=
for suite in "$@"; do
  tests="${tests:+$tests && }forge test --fail-fast --match-contract '$suite'"
done
contracts=$(cd "$(dirname "$0")/.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp" 2>/dev/null || true' EXIT
# The tests sign through ../sdk and ../tools (vm.ffi), so the copy keeps that layout.
mkdir "$tmp/contracts"
(cd "$contracts" && tar -cf - --exclude ./out --exclude ./cache --exclude ./broadcast .) | tar -xf - -C "$tmp/contracts"
ln -s "$contracts/../sdk" "$tmp/sdk"
ln -s "$contracts/../tools" "$tmp/tools"
cd "$tmp/contracts"
# --comprehensive: go on with the smaller changes to a line whose removal went unnoticed. Of what the tool prints,
# keep the uncaught changes, each on one line (a change to a statement of several lines is printed over several),
# and the totals.
slither-mutate . --contract-names "$contract" --test-cmd "$tests" --timeout "${MUTATION_TIMEOUT:-900}" \
  --ignore-dirs lib,test --output-dir "$tmp/mutants" --comprehensive -v 2>&1 |
  awk '
    /\[[A-Z]+\] Line [0-9]+: / { entry = ""; inside = 1 }
    inside {
      line = $0
      sub(/^[ \t]+/, "", line)
      entry = (entry == "" ? line : entry " " line)
      if ($0 ~ /--> (UNCAUGHT|CAUGHT|COMPILATION FAILURE)/) {
        inside = 0
        if (entry ~ /--> COMPILATION FAILURE/) unbuilt++
        if (entry ~ /--> UNCAUGHT/) { sub(/^.*Slither-Mutate:/, "", entry); print entry; fflush() }
      }
      next
    }
    /Tests took too long/ { late++ }
    /mutants: |Finished mutation/ { sub(/^.*Slither-Mutate:/, ""); print; fflush() }
    END { printf "%d changes did not compile and were not run; %d ran out of time and count as caught\n", unbuilt, late }
  '
