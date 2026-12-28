#!/bin/sh
# Verify the committed engine: rebuild wasm/aam_engine.wasm in a temporary copy of its sources with
# scripts/build-wasm.sh (the same digest-pinned container, so it needs Docker and node), and fail
# unless the rebuilt binary, its stamp and wasm/Cargo.lock are byte for byte the committed ones.
#
#   sh packages/aam/scripts/verify-wasm.sh
#   sh packages/aam/scripts/verify-wasm.sh --compare <committed-dir> <rebuilt-dir>
#   sh packages/aam/scripts/verify-wasm.sh --stamp-only
#
# The copy holds only the stamp's input files, apps/gate/Cargo.lock and wasm-stamp.mjs, at a path
# that is not the checkout's, so a pass also shows the bytes do not depend on where the checkout
# is. Nothing in the checkout is written. It builds for linux/arm64, the one canonical platform
# (natively on an arm64 machine, emulated elsewhere; build-wasm.sh says why). AAM_WASM_VERBOSE and
# CARGO_BUILD_JOBS pass through to build-wasm.sh.
#
# The comparison is byte for byte (cmp); the SHA-256 hashes are only for the message, so a missing
# sha256sum or shasum can never turn a difference into "ok". --compare runs only that comparison,
# on two folders holding the three files (no Docker, no node).
#
# --stamp-only is the offline check for reviewers (node only: no Docker, no network): the input hash
# of the checkout's sources (wasm-stamp.mjs inputs) and the binary's sha256 must be the stamp's. It
# shows the binary is the one the stamp names and the sources are the ones it names; only the
# rebuild shows those sources build exactly that binary.
set -eu

pkg=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
repo=$(cd "$pkg/../.." && pwd)

# For the message only: the decision is cmp's.
sha256() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum <"$1" 2>/dev/null | cut -d' ' -f1
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 <"$1" 2>/dev/null | cut -d' ' -f1
  else
    printf '(unknown: no sha256sum or shasum)'
  fi
}

# compare <committed-dir> <rebuilt-dir>: each file must be byte for byte the same.
compare() {
  command -v cmp >/dev/null 2>&1 || {
    echo "verify-wasm: FAIL: cmp is not installed, so nothing can be compared" >&2
    return 1
  }
  result=0
  for f in aam_engine.wasm aam_engine.wasm.stamp.json Cargo.lock; do
    rebuilt=$(sha256 "$2/$f") || rebuilt=""
    if cmp -s "$1/$f" "$2/$f"; then
      printf 'verify-wasm: ok: packages/aam/wasm/%s, sha256 %s\n' "$f" "${rebuilt:-(unknown)}"
    else
      committed=$(sha256 "$1/$f") || committed=""
      printf 'verify-wasm: FAIL: packages/aam/wasm/%s differs from its rebuild: committed sha256 %s, rebuilt sha256 %s\n' \
        "$f" "${committed:-(unknown)}" "${rebuilt:-(unknown)}" >&2
      result=1
    fi
  done
  if [ "$result" = 0 ]; then
    printf 'verify-wasm: the committed engine is the one its sources build\n'
  else
    printf 'verify-wasm: the committed engine is not what its sources build; rebuild it with packages/aam/scripts/build-wasm.sh and commit the binary, its stamp and wasm/Cargo.lock\n' >&2
  fi
  return "$result"
}

usage="usage: verify-wasm.sh [--compare <committed-dir> <rebuilt-dir> | --stamp-only]"
case ${1:-} in
  --compare)
    [ "$#" = 3 ] || { echo "$usage" >&2; exit 2; }
    status=0
    compare "$2" "$3" || status=$?
    exit "$status"
    ;;
  --stamp-only)
    [ "$#" = 1 ] || { echo "$usage" >&2; exit 2; }
    exec node "$pkg/scripts/wasm-stamp.mjs" check
    ;;
  "") ;;
  *) echo "$usage" >&2; exit 2 ;;
esac

work=$(mktemp -d "${TMPDIR:-/tmp}/aam-wasm-verify.XXXXXX")
trap 'rm -rf "$work"' EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

mkdir "$work/tree"
node "$pkg/scripts/wasm-stamp.mjs" files >"$work/files"
grep -qx 'apps/gate/gate-core/Cargo.toml' "$work/files" || { echo "verify-wasm: wasm-stamp.mjs listed no input files" >&2; exit 1; }
printf '%s\n' apps/gate/Cargo.lock packages/aam/scripts/wasm-stamp.mjs >>"$work/files"
(cd "$repo" && COPYFILE_DISABLE=1 tar -cf - -T "$work/files") | (cd "$work/tree" && tar -xf -)

sh "$work/tree/packages/aam/scripts/build-wasm.sh"

status=0
compare "$pkg/wasm" "$work/tree/packages/aam/wasm" || status=$?
exit "$status"
