//! What a note costs its caller: `cargo run --release --example cost`. The recorder may take 0.2 ms of
//! a judgment at most; this prints the mean, the 99.9th percentile and the worst of 200,000 notes, on
//! a folder that works and on one it may not write to, with a line and a live change in every one, and
//! then what a shell hook spends after its answer.

use std::time::Instant;

use aam_activity::format::{Blocked, Cut, Kind, Place, Tool};
use aam_activity::sys::Files;
use aam_activity::{record, time, Lasting, Note, Recorder};

fn main() {
    let tmp = std::env::temp_dir().join(format!("quis-activity-cost-{}", std::process::id()));
    std::fs::create_dir(&tmp).unwrap();
    for dir in [tmp.join("activity"), tmp.clone()] {
        let recorder = Recorder::start(&dir, Tool::ClaudeCode, Lasting::Process).unwrap();
        let mut took: Vec<u128> = (0..200_000)
            .map(|_| {
                let started = Instant::now();
                recorder.note(1, Tool::ClaudeCode, [
                    Note::Judged { n: 3, hosted: 1 },
                    Note::Masked { place: Place::Prompt, kind: Kind::Secret, n: 2 },
                    Note::Cut { place: Place::ToolResult, kind: Cut::Pattern, n: 1 },
                ]);
                started.elapsed().as_nanos()
            })
            .collect();
        took.sort_unstable();
        let us = |n: u128| n as f64 / 1000.0;
        println!(
            "mean {:.2} us, p99.9 {:.2} us, worst {:.2} us",
            us(took.iter().sum::<u128>() / took.len() as u128),
            us(took[took.len() * 999 / 1000]),
            us(*took.last().unwrap())
        );
        let started = Instant::now();
        drop(recorder);
        println!("end {:.2} ms", started.elapsed().as_secs_f64() * 1000.0);
    }
    // A shell hook's whole share, after its answer: a thread, the folder's checks, two lines.
    let dir = tmp.join("activity");
    let mut took: Vec<f64> = (0..2_000)
        .map(|_| {
            let started = Instant::now();
            let dir = dir.clone();
            record::within(record::END_WITHIN, move || {
                record::once(&dir, (7, 100), Tool::ClaudeCode, [Note::Judged { n: 1, hosted: 0 }, Note::Blocked(Blocked::Attack)]);
                Files::new(&dir).sweep(time::now());
            });
            started.elapsed().as_secs_f64() * 1e6
        })
        .collect();
    took.sort_by(f64::total_cmp);
    println!("a hook: median {:.0} us, p99 {:.0} us", took[1_000], took[1_980]);
    std::fs::remove_dir_all(&tmp).unwrap();
}
