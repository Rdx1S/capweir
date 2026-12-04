#!/bin/sh
# Runs the Foundry suite on Safe v1.5.0 instead of the pinned v1.4.1. The tag's contracts are taken from the
# safe-smart-account submodule into a temporary folder and remapped in; the build goes there too, so the default
# build is left alone. Extra arguments go to `forge test`, e.g. `--match-contract PQGuardTest`.
set -eu
cd "$(dirname "$0")/.."
tag=${SAFE_TAG:-v1.5.0}
if ! git -C lib/safe-smart-account rev-parse -q --verify "$tag^{commit}" >/dev/null; then
  echo "the submodule has no $tag tag: git -C lib/safe-smart-account fetch --tags" >&2
  exit 1
fi
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
git -C lib/safe-smart-account archive "$tag" contracts | tar -x -C "$tmp"
FOUNDRY_ALLOW_PATHS="[\"$tmp\"]" forge test --out "$tmp/out" --cache-path "$tmp/cache" \
  --remappings "@safe-global/safe-contracts/=$tmp/contracts/" "$@"
