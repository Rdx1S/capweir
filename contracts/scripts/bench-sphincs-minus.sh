#!/bin/sh
# Runs SPHINCS-'s SLH-DSA-SHA2-128-24 verifier and this repository's on the same 17 signatures, and prints the gas of
# each verify call's own execution (bench/SphincsMinus.t.sol). SPHINCS- (https://github.com/nconsigny/SPHINCS-, MIT)
# is fetched at a pinned commit into bench/vendor/, which git ignores: none of its code is committed here.
#
# Usage: scripts/bench-sphincs-minus.sh
set -eu
cd "$(dirname "$0")/.."
commit=041097ee0e1bbd1c264dbf8a2e3908b883e51d15
mkdir -p bench/vendor
curl -fsSL -o bench/vendor/SphincsMinus128_24.sol \
  "https://raw.githubusercontent.com/nconsigny/SPHINCS-/$commit/legacy/src/sha/SLH-DSA-SHA2-128-24verifier.sol"
FOUNDRY_PROFILE=bench forge test -vv
