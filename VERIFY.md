# Checking a release yourself

A release holds four archives, each with its `.sha256`, and `install.sh` (the script behind the one line), `SHA256SUMS` (the
SHA-256 of each) and `quis-release.json` (each archive's name and SHA-256, which the Claude Code plugin pins). GitHub
attests which workflow of this repository built them, from which tag. That shows that our workflow made a file, not who started it:
whoever took over the GitHub account could do that too. Download `SHA256SUMS` next to your archive, then:

```sh
shasum -a 256 --ignore-missing -c SHA256SUMS
gh attestation verify quis-v<version>-<target>.tar.gz --repo KenanKStipek/quis \
  --signer-workflow KenanKStipek/quis/.github/workflows/release.yml --source-ref refs/tags/v<version>
```

On Linux the first command may be called `sha256sum --ignore-missing -c SHA256SUMS`. `gh` is GitHub's own command line. The targets are
`aarch64-apple-darwin`, `x86_64-apple-darwin`, `aarch64-unknown-linux-musl` and `x86_64-unknown-linux-musl`.

A release that is out can't be changed any more, neither its files nor its tag.

## The one line

```sh
curl -fsSL https://github.com/KenanKStipek/quis/releases/latest/download/install.sh | sh
```

GitHub leads it to the newest release's `install.sh`. The script holds the SHA-256 of that release's four archives and starts
nothing that doesn't match. To look at it before you run it, save it, and check it like an archive. `<version>` is the one
that the page of the newest release names, not the one in the script: an older release's script is genuine too.

```sh
curl -fsSLO https://github.com/KenanKStipek/quis/releases/latest/download/install.sh
gh attestation verify install.sh --repo KenanKStipek/quis \
  --signer-workflow KenanKStipek/quis/.github/workflows/release.yml --source-ref refs/tags/v<version>
less install.sh
```

## On a Mac

The programs are signed ad hoc, not notarized by Apple. What `curl` downloads, macOS starts without a question. What a
browser downloads gets a mark (`com.apple.quarantine`), which stays on what you unpack from it, also with `tar`; macOS then
refuses to start `quis`. After you have checked the archive, this takes the mark off the unpacked folder:

```sh
xattr -dr com.apple.quarantine <the unpacked folder>
```

`spctl --assess` says "rejected" of `quis` before and after that: it asks whether Apple knows the program, not whether it may start.

## The engine (WebAssembly)

`packages/aam/wasm/aam_engine.wasm` is gate-core compiled to WebAssembly: the engine the TypeScript
packages, pi's extension and the browser extension run. It is committed as a binary, so anyone can rebuild it and
compare, byte for byte (needs Docker and node; the build runs in a digest-pinned Rust container
with the sources at a fixed path, so the result does not depend on where your clone is):

```sh
sh packages/aam/scripts/verify-wasm.sh
```

The engine is built, and verified, as `linux/arm64` only: the bytes are the same from any clone on
`linux/arm64`, not across architectures. On Apple silicon or another arm64 machine that runs
natively. On an amd64 machine Docker must emulate arm64 (QEMU/binfmt, slowly), or run it on an
arm64 machine; without emulation the build fails, which is not a mismatch in the engine.

CI runs the same check on every change, and every release runs it before publishing anything: the engine in pi's extension,
which is in every archive, is the one that these sources build.
