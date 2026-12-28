#!/bin/sh
# Rebuild wasm/aam_engine.wasm from gate-core. The binary is committed so the TS packages
# test and run without a Rust toolchain; rerun this whenever apps/gate/gate-core changes
# (test/wasm-stamp.test.ts fails until you do), and commit the binary, its stamp and
# wasm/Cargo.lock together.
#
# Rebuilding the engine needs Docker (and node, for the stamp): the committed wasm comes only
# from this container build, so anyone can rebuild it and get the same bytes
# (scripts/verify-wasm.sh does, and CI runs it).
#
# Reproducible:
#   - one digest-pinned image (below) whose Rust is the toolchain wasm/rust-toolchain.toml pins,
#     plus the wasm32 target;
#   - the sources at one fixed path, /src, whatever the checkout's own path: cargo hashes a path
#     dependency's absolute path into every crate's -C metadata (gate-core lives outside this
#     crate's workspace), and --remap-path-prefix does not touch that hash;
#   - only the stamp's input files go in (node scripts/wasm-stamp.mjs files), plus
#     apps/gate/Cargo.lock: the crates gate-core shares with the gate server are taken at the
#     versions it pins (cargo prunes it to this crate's graph, keeping those versions); and the
#     bench and example gate-core declares, as empty files (wasm-stamp.mjs TARGET_STUBS);
#   - every path in the container is remapped out of the binary;
#   - the embedded build ID (aam_build_id) is the stamp's input hash: file contents and
#     repo-relative paths only, computed here outside the container (the image has no node).
#
# One canonical platform, linux/arm64, passed to Docker explicitly: the bytes are identical from any
# checkout path on linux/arm64 (shown on a Mac and checked in CI on GitHub's arm64 runners), and
# are NOT claimed identical across architectures. cargo hashes the build machine's `rustc -vV`
# `host:` line into the -C metadata of host-built units (build scripts, proc-macros), and every
# crate's -C metadata mixes in its dependencies' (cargo 0.95, compilation_files.rs:
# hash_rustc_version, compute_metadata), so an amd64 build is expected to differ. On an amd64
# machine Docker emulates arm64 (slowly), or run this on an arm64 machine. AAM_WASM_PLATFORM
# overrides the platform for experiments only: the stamp records it, and the stamp test accepts
# only linux/arm64. CARGO_BUILD_JOBS (1 to 999) limits cargo's parallel jobs; AAM_WASM_VERBOSE=1
# passes -v to cargo (rustc's command lines, -C metadata included). Neither changes the bytes.
set -eu

image=rust:1.94.0-slim-trixie@sha256:f7bf1c266d9e48c8d724733fd97ba60464c44b743eb4f46f935577d3242d81d0

pkg=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
repo=$(cd "$pkg/../.." && pwd)
cd "$pkg/wasm"

fail() {
  printf 'build-wasm: %s\n' "$*" >&2
  exit 1
}

# CARGO_BUILD_JOBS reaches the container's environment: digits only, so nothing else rides along.
case ${CARGO_BUILD_JOBS:-} in
  "" | [1-9] | [1-9][0-9] | [1-9][0-9][0-9]) ;;
  *) fail "CARGO_BUILD_JOBS must be a number of jobs from 1 to 999 (or unset), so it was not used" ;;
esac

toolchain=$(sed -n 's/^channel = "\(.*\)"/\1/p' rust-toolchain.toml)
case $image in
  "rust:$toolchain-slim-"*@sha256:*) ;;
  *) fail "the build image $image is not Rust $toolchain (wasm/rust-toolchain.toml)" ;;
esac
command -v docker >/dev/null 2>&1 || fail "rebuilding the engine needs Docker (the committed wasm comes only from the container build)"
command -v node >/dev/null 2>&1 || fail "rebuilding the engine needs node (the stamp)"

platform=${AAM_WASM_PLATFORM:-linux/arm64}
verbose=""
[ "${AAM_WASM_VERBOSE:-}" != 1 ] || verbose=-v
jobs=""
[ -z "${CARGO_BUILD_JOBS:-}" ] || jobs="CARGO_BUILD_JOBS=$CARGO_BUILD_JOBS"

work=$(mktemp -d "${TMPDIR:-/tmp}/aam-wasm-build.XXXXXX")
name="aam-wasm-build-$$"
cleanup() {
  docker rm -f "$name" >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

# One container for the whole build. Its only process is a bounded sleep: if this script is killed
# outright, the container still stops (and removes itself) within the hour.
docker run -d --rm --name "$name" --platform="$platform" "$image" sleep 3600 >/dev/null
in_container() {
  # shellcheck disable=SC2086
  docker exec -w /src/packages/aam/wasm "$name" env $jobs "$@"
}

# The sources, at /src. The list is read before anything is written here.
node "$pkg/scripts/wasm-stamp.mjs" files | grep -vx 'packages/aam/wasm/Cargo.lock' >"$work/files"
grep -qx 'apps/gate/gate-core/Cargo.toml' "$work/files" || fail "wasm-stamp.mjs listed no input files"
echo apps/gate/Cargo.lock >>"$work/files"
(cd "$repo" && COPYFILE_DISABLE=1 tar -cf - -T "$work/files") |
  docker exec -i "$name" sh -c 'mkdir /src && tar --no-same-owner --warning=no-unknown-keyword -xf - -C /src'
# The bench and example gate-core's manifest declares: cargo needs the files to parse it, and never
# builds them for a dependency, so they go in empty.
node "$pkg/scripts/wasm-stamp.mjs" stubs |
  docker exec -i -w /src "$name" sh -c 'while read -r f; do mkdir -p "$(dirname "$f")" && : >"$f"; done'
docker exec "$name" rustup target add wasm32-unknown-unknown

# Shared crates at the gate's versions: start from the gate's lockfile and let cargo prune it to
# this crate's graph. The input hash covers the result, so it is resolved first.
in_container sh -c 'cp ../../../apps/gate/Cargo.lock Cargo.lock && cargo metadata --format-version 1 >/dev/null'
in_container cat Cargo.lock >"$work/Cargo.lock"
cp "$work/Cargo.lock" Cargo.lock
AAM_BUILD_ID=$(node "$pkg/scripts/wasm-stamp.mjs" inputs)
printf '%s\n' "$AAM_BUILD_ID" | grep -Eqx '[0-9a-f]{64}' || fail "wasm-stamp.mjs gave no input hash"

# rustc applies the last matching prefix; these do not overlap.
# shellcheck disable=SC2086
in_container env AAM_BUILD_ID="$AAM_BUILD_ID" \
  RUSTFLAGS="--remap-path-prefix=/usr/local/cargo=/cargo --remap-path-prefix=/usr/local/rustup=/rustup --remap-path-prefix=/src=/archangel-michael" \
  cargo build $verbose --release --locked --target wasm32-unknown-unknown
in_container cat target/wasm32-unknown-unknown/release/aam_engine.wasm >"$work/aam_engine.wasm"

leaks=$(strings "$work/aam_engine.wasm" | grep -cE "/src/(apps|packages)/|/usr/local/(cargo|rustup)|/root/|$HOME|$repo" || true)
[ "$leaks" = 0 ] || fail "aam_engine.wasm still embeds $leaks local path(s)"
cp "$work/aam_engine.wasm" aam_engine.wasm
node "$pkg/scripts/wasm-stamp.mjs" write "$toolchain" "$image" "$platform"
wasm=aam_engine.wasm
echo "aam_engine.wasm: $(wc -c <"$wasm" | tr -d ' ') bytes raw, $(gzip -9 -c "$wasm" | wc -c | tr -d ' ') bytes gzipped, sha256 $(node -e 'process.stdout.write(require("crypto").createHash("sha256").update(require("fs").readFileSync(process.argv[1])).digest("hex"))' "$wasm")"
