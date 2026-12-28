//! Criterion benches for `gate_core::process` (the latency target: p50 < 5 ms, p99 < 25 ms).
//! Run with `cargo bench --manifest-path apps/gate/Cargo.toml`.
//! The percentile harness is `examples/latency.rs`: p50/p90/p99 of wall and CPU time per case,
//! exiting non-zero unless every case holds p50 under 5 ms and p99 under 25 ms.

use std::hint::black_box;

use criterion::{criterion_group, criterion_main, Criterion};
use gate_core::{bench_pack, builtin_policy, process_with_rule_pack, RulePack};

// Shared with the latency example, which also reads `gating`.
#[allow(dead_code)]
#[path = "corpus.rs"]
mod corpus;

fn bench_pipeline(c: &mut Criterion) {
    for case in corpus::corpus() {
        let policy = builtin_policy(case.policy).expect("built-in policy");
        let pack = (case.pack_rules > 0).then(|| RulePack::compile(&bench_pack(case.pack_rules)).expect("bench pack compiles"));
        c.bench_function(case.name, |b| b.iter(|| process_with_rule_pack(black_box(&case.prompt), &policy, pack.as_ref())));
    }
}

criterion_group!(benches, bench_pipeline);
criterion_main!(benches);
