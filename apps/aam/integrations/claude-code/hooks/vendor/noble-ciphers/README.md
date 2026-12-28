# Vendored: @noble/ciphers 2.4.0 (ChaCha20-Poly1305 only)

The quis mod seals what it sends its `quis sidecar` with ChaCha20-Poly1305 (RFC 8439). Claude
Code's mod runtime offers no cipher of its own (its `crypto.subtle` has only `digest`), so this
folder carries the audited, MIT-licensed implementation from
[@noble/ciphers](https://github.com/paulmillr/noble-ciphers), unmodified.

- Package: `@noble/ciphers` 2.4.0, tarball
  `https://registry.npmjs.org/@noble/ciphers/-/ciphers-2.4.0.tgz`, integrity
  `sha512-AnjFn0Jv92laAkvMrghlFZq4qQCIN/4DxFV/eooqtC2YTjB7kBeLMS2T9KJX4Dn+ZVXLOwK0lSgqDtx9gvxtiw==`.
- Files copied byte for byte from the package root (its compiled ES modules), with their sha256,
  which `quis/tests/claude_plugin.rs` checks:

| File | sha256 |
|---|---|
| `chacha.js` | `5f1c00575e227b75163f4bac50b79442dec50ee3047c46c18887808ba8af0a69` |
| `_arx.js` | `ead142ba410404c0698bb80e0d6f77780799bb77a9e3b098cf0f9fca1c486e37` |
| `_poly1305.js` | `5d2afd73b40dbafb7b6740c6e6388e7123c79a4e57306861b28c5734925fa84d` |
| `utils.js` | `a443ec1f60d1aaa25d1b7d8c102d33c0e8e6d683ada1ad17be9c32e69170ff95` |
| `LICENSE` | `f36671a5487c9c5050efacb58011c37c24c55a889803cb036cf9d9a6347c1e2d` |

The mod imports only `chacha20poly1305` from `chacha.js`. To update, copy the same four files
from a newer release, check its integrity against the registry, and update this table and the
test.
