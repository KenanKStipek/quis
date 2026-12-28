# Contributing

Thank you for helping. This repository is published from another one, where `quis` is developed, so a few things work
differently here.

## How a change gets in

1. Open a pull request against `main`. The checks run once a maintainer has had a look at it.
2. A maintainer reads it here. An accepted change is applied where `quis` is developed, with you as its author.
3. The next publication brings it back here. Your pull request is then closed, with a link to it.

For anything larger than a fix, open an issue first, so that no work is lost.

**A missed key or number** is best reported as an issue with a made-up value of the same shape. The engine's rules are in
`apps/gate/gate-core/src`.

**Attack phrases:** `quis` has the well-known ones, and new ones aren't added here for now, so please don't put work into a patch for them. A
known one that slips through, or something harmless that is taken out, is worth an issue.

## Sign your work

Each commit says with a `Signed-off-by` line that you may give it
([Developer Certificate of Origin](https://developercertificate.org/)):

```sh
git commit -s -m "gate-core: what changes"
```

## Before you open a pull request

```sh
cargo test --manifest-path apps/gate/Cargo.toml        # the engine
cargo test --manifest-path apps/aam/Cargo.toml         # quis itself
python3 conformance/aam/reference.py --check
pnpm install && pnpm lint && pnpm typecheck && pnpm test   # the TypeScript packages (Node 24)
```

- The same text, settings and version always give the same result: no clock, no chance, no network in the engine.
- A text, a real value or the list of placeholders is never logged, written to a disk or sent.
- Values in tests are made up and look it: `sk-test-CANARY-…`, `jane@example.com`, `555-0100`.
- A test that measures its own work measures processor time, not the clock: `apps/gate/gate-core/tests/support/cost.rs`,
  `packages/aam/test/cost/measure.ts`. Across processes it counts what happened. So a slow computer turns nothing red.
- The tests that try random texts start from one number (`.cargo/config.toml`), so that they say the same for everybody. To look further:
  `PROPTEST_RNG_SEED=12345 cargo test …`. What that finds is worth an issue.
- A change to `conformance/` needs the same change in Rust, TypeScript and Python.

What could be misused goes to [SECURITY.md](SECURITY.md), not into a pull request.
