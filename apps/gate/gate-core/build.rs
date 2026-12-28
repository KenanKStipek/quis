//! Compiles the personal-name lexicon (`data/names/*.tsv`) into one `fst::Map`
//! (folded key → value bits, `src/names/bits.rs`) in `OUT_DIR/names.fst`, and the entity phrases
//! (`data/names/phrases.tsv`, second look) into one `fst::Set` in `OUT_DIR/phrases.fst`, which the
//! detector includes as static bytes. No network: the TSVs are committed, built by
//! `apps/gate/tools/names`, and the FST's sha256 is pinned (`names::lexicon` tests). FST
//! construction is deterministic for sorted input.
//!
//! It also computes gate-core's build id (`src/build_id.rs`, `gate_core::BUILD_ID`): a digest of
//! the sources, this script, the rule data and the manifests, so the script runs again whenever
//! any of them changes.

use std::collections::BTreeMap;
use std::path::Path;

#[allow(dead_code)]
#[path = "src/build_id.rs"]
mod build_id;

#[allow(dead_code)]
mod bits {
    include!("src/names/bits.rs");
}

fn rows(path: &Path) -> Vec<Vec<String>> {
    let text = std::fs::read_to_string(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    text.lines()
        .skip(1)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| l.split('\t').map(str::to_string).collect())
        .collect()
}

fn flag(name: &str) -> u64 {
    bits::FLAG_NAMES
        .iter()
        .find(|(n, _)| *n == name)
        .map(|(_, b)| *b)
        .unwrap_or_else(|| panic!("unknown flag {name:?}"))
}

fn main() {
    // At run time, not `env!`: a target shared by two checkouts reuses one compiled build script.
    let manifest_dir = std::path::PathBuf::from(std::env::var_os("CARGO_MANIFEST_DIR").expect("cargo sets CARGO_MANIFEST_DIR"));
    let dir = manifest_dir.join("data/names");
    for file in ["given.tsv", "surnames.tsv", "flags.tsv", "ambiguity_overrides.tsv", "phrases.tsv"] {
        println!("cargo:rerun-if-changed=data/names/{file}");
    }
    println!("cargo:rerun-if-changed=src/names/bits.rs");
    // The build id's inputs (directories are scanned whole).
    for input in build_id::INPUTS {
        let path = input.strip_prefix("gate-core/").map_or_else(|| format!("../{input}"), str::to_string);
        println!("cargo:rerun-if-changed={path}");
    }
    let gate_dir = manifest_dir.parent().expect("gate-core has a parent directory");
    let id = build_id::build_id(gate_dir).unwrap_or_else(|e| panic!("gate-core's build id: {e}"));
    println!("cargo:rustc-env=GATE_CORE_BUILD_ID={id}");

    let mut map: BTreeMap<String, u64> = BTreeMap::new();
    for (file, kind, shift) in [
        ("given.tsv", bits::GIVEN, bits::GIVEN_BAND_SHIFT),
        ("surnames.tsv", bits::SURNAME, bits::SURNAME_BAND_SHIFT),
    ] {
        for row in rows(&dir.join(file)) {
            let band: u64 = row[1].parse().expect("band");
            assert!((1..=2).contains(&band), "{file}: {} has band {band}", row[0]);
            *map.entry(row[0].clone()).or_default() |= kind | (band << shift);
        }
    }
    for row in rows(&dir.join("flags.tsv")) {
        let value = map.get_mut(&row[0]).unwrap_or_else(|| panic!("flags.tsv: {} is not a name key", row[0]));
        for f in row[1].split(',') {
            *value |= flag(f);
        }
    }
    // Hand corrections (reviewed; `+FLAG` sets, `-FLAG` clears): they change flags, never keys.
    for row in rows(&dir.join("ambiguity_overrides.tsv")) {
        let value = map
            .get_mut(&row[0])
            .unwrap_or_else(|| panic!("ambiguity_overrides.tsv: {} is not a name key", row[0]));
        for change in row[1].split(',') {
            match change.split_at(1) {
                ("+", f) => *value |= flag(f),
                ("-", f) => *value &= !flag(f),
                _ => panic!("ambiguity_overrides.tsv: {change:?} is not +FLAG or -FLAG"),
            }
        }
    }

    let mut builder = fst::MapBuilder::memory();
    for (key, value) in &map {
        builder.insert(key, *value).expect("sorted, unique keys");
    }
    let bytes = builder.into_inner().expect("fst");
    let out_dir = std::path::PathBuf::from(std::env::var("OUT_DIR").expect("OUT_DIR"));
    std::fs::write(out_dir.join("names.fst"), bytes).expect("write names.fst");

    // Entity phrases (second look): folded, space-joined keys; the set holds the keys only.
    let phrases: std::collections::BTreeSet<String> = rows(&dir.join("phrases.tsv")).into_iter().map(|r| r[0].clone()).collect();
    let mut builder = fst::SetBuilder::memory();
    for key in &phrases {
        assert!(!key.is_empty() && key.trim() == key, "phrases.tsv: {key:?}");
        builder.insert(key).expect("sorted, unique keys");
    }
    std::fs::write(out_dir.join("phrases.fst"), builder.into_inner().expect("fst")).expect("write phrases.fst");
}
