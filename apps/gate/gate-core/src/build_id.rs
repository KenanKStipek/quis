//! gate-core's build id ([`crate::BUILD_ID`]): a SHA-256 over everything of gate-core's that
//! decides a verdict — its sources (`src/`), its build script, the rule data the build script
//! compiles (`data/`), its manifest and the workspace manifest it inherits its version and edition
//! from. `build.rs` computes it (this file is included there too) and the crate embeds it, so two
//! builds of the same sources have the same id wherever the checkout is, and any change to them
//! gives a new one. Tests, benches and examples are not inputs: they never reach the engine; nor
//! are the test-only modules in `src/` (`tests.rs`, `*_tests.rs`, compiled under `cfg(test)` only)
//! or files no checkout tracks (dotfiles such as `.DS_Store`, editor files ending `~` or named
//! `#…#`), so a checkout and a clean copy of it agree ([`is_input`]; the wasm stamp skips the same).
//!
//! The format is the engine wasm's provenance stamp's (`packages/aam/scripts/wasm-stamp.mjs`,
//! `inputsHash`), restricted to gate-core's inputs: one line per file, `path NUL sha256(content)
//! LF`, the paths relative to the repository (`apps/gate/…`) with `/`, sorted; the id is the
//! SHA-256 of the lines, in lowercase hex. A manifest is hashed without its `license =` lines and
//! its `[workspace]` `members` and `default-members` arrays, as the stamp hashes it.

use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

/// Where gate-core sits in the repository: the paths the lines name start with this.
pub const PREFIX: &str = "apps/gate/";

/// The input files and directories, relative to the gate workspace (gate-core's parent). The
/// workspace manifest is an input when it is there (a build from a packaged crate has none).
pub const INPUTS: [&str; 5] = ["Cargo.toml", "gate-core/Cargo.toml", "gate-core/build.rs", "gate-core/data", "gate-core/src"];

/// A Cargo.toml as the id sees it: without `license = …` lines and without the `members` and
/// `default-members` arrays of `[workspace]` (single- or multi-line). As the stamp's
/// `manifestForStamp`.
pub fn manifest_for_id(text: &str) -> String {
    let mut out: Vec<&str> = Vec::new();
    let mut table = String::new();
    let mut skipping_array = false;
    for line in text.split('\n') {
        if skipping_array {
            if line.contains(']') {
                skipping_array = false;
            }
            continue;
        }
        let trimmed = line.trim();
        if let Some(inner) = trimmed.strip_prefix('[').and_then(|t| t.strip_suffix(']')) {
            if !inner.is_empty() && !inner.contains(']') {
                table = inner.trim().to_string();
            }
        }
        let key_is = |key: &str| line.trim_start().strip_prefix(key).is_some_and(|rest| rest.trim_start().starts_with('='));
        if key_is("license") {
            continue;
        }
        if table == "workspace" && (key_is("members") || key_is("default-members")) {
            skipping_array = line.contains('[') && !line.contains(']');
            continue;
        }
        out.push(line);
    }
    out.join("\n")
}

/// Whether a file named `name` (no directory) inside an input directory is an input: not a file
/// no checkout tracks (a dotfile, an editor's `name~` or `#name#`) and not a test-only module
/// (`tests.rs`, `*_tests.rs`). As the wasm stamp's `isInput`.
pub fn is_input(name: &str) -> bool {
    !(name.starts_with('.') || name.ends_with('~') || name.starts_with('#') || name == "tests.rs" || name.ends_with("_tests.rs"))
}

/// Every input file under `path` (itself, if it is a file), relative to `root`.
fn files(root: &Path, path: &Path, out: &mut Vec<PathBuf>) -> std::io::Result<()> {
    let abs = root.join(path);
    if !abs.is_dir() {
        if abs.is_file() {
            out.push(path.to_path_buf());
        }
        return Ok(());
    }
    for entry in std::fs::read_dir(&abs)? {
        let entry = entry?;
        let name = entry.file_name();
        if entry.path().is_dir() || is_input(&name.to_string_lossy()) {
            files(root, &path.join(name), out)?;
        }
    }
    Ok(())
}

/// The input files of the gate workspace at `gate_dir`, relative to it with `/`, sorted.
pub fn input_files(gate_dir: &Path) -> std::io::Result<Vec<String>> {
    let mut found = Vec::new();
    for input in INPUTS {
        files(gate_dir, Path::new(input), &mut found)?;
    }
    let mut names: Vec<String> = found
        .iter()
        .map(|p| p.components().map(|c| c.as_os_str().to_string_lossy().into_owned()).collect::<Vec<_>>().join("/"))
        .collect();
    names.sort();
    Ok(names)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The build id of the gate workspace at `gate_dir` (the directory holding `gate-core/`).
pub fn build_id(gate_dir: &Path) -> std::io::Result<String> {
    let mut lines = Sha256::new();
    for name in input_files(gate_dir)? {
        let data = std::fs::read(gate_dir.join(&name))?;
        let content = match name.ends_with("Cargo.toml") {
            true => manifest_for_id(&String::from_utf8_lossy(&data)).into_bytes(),
            false => data,
        };
        lines.update(format!("{PREFIX}{name}\0{}\n", hex(&Sha256::digest(&content))));
    }
    Ok(hex(&lines.finalize()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The gate workspace this crate was built from.
    fn gate_dir() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().to_path_buf()
    }

    /// A copy of the inputs (and, to show they are no inputs, a test and an example) in a new
    /// directory that is not the checkout.
    fn copy() -> (PathBuf, PathBuf) {
        let base = std::env::temp_dir().join(format!("gate-core-build-id-{}-{:?}", std::process::id(), std::thread::current().id()));
        let _ = std::fs::remove_dir_all(&base);
        let to = base.join("elsewhere/gate");
        let from = gate_dir();
        let mut all = input_files(&from).unwrap();
        all.push("gate-core/tests/stages.rs".into());
        for name in all {
            let target = to.join(&name);
            std::fs::create_dir_all(target.parent().unwrap()).unwrap();
            std::fs::copy(from.join(&name), target).unwrap();
        }
        (base, to)
    }

    #[test]
    fn the_embedded_id_is_the_digest_of_the_sources_now() {
        // A stale id (the build script not run again after a source changed) fails here.
        assert_eq!(crate::BUILD_ID, build_id(&gate_dir()).unwrap());
        assert_eq!(crate::BUILD_ID.len(), 64);
        assert!(crate::BUILD_ID.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()));
    }

    #[test]
    fn the_inputs_are_the_sources_the_rule_data_and_the_manifests() {
        let files = input_files(&gate_dir()).unwrap();
        for needed in ["Cargo.toml", "gate-core/Cargo.toml", "gate-core/build.rs", "gate-core/src/lib.rs", "gate-core/src/build_id.rs", "gate-core/data/names/given.tsv"] {
            assert!(files.iter().any(|f| f == needed), "{needed} is an input");
        }
        assert!(!files.iter().any(|f| f.starts_with("gate-core/tests/") || f.starts_with("gate-core/benches/") || f.starts_with("gate-core/examples/")));
        assert!(!files.iter().any(|f| f.starts_with("gate-server/") || f.starts_with("am-circuit/")));
        for test_only in ["gate-core/src/stages_tests.rs", "gate-core/src/fidelity_tests.rs", "gate-core/src/names/tests.rs"] {
            assert!(!files.iter().any(|f| f == test_only), "{test_only} is compiled under cfg(test) only");
        }
    }

    /// The build script reads the checkout it runs for, never the one it was compiled in: a target
    /// directory shared by two checkouts reuses one compiled build script (cargo's metadata for a
    /// path package is workspace-relative), so a path baked in with `env!` would digest the first
    /// checkout's sources. Running two checkouts against one target is too heavy for this suite; the
    /// embedded-id test above catches the effect in a full run, and this guards the cause.
    #[test]
    fn the_build_script_reads_the_manifest_dir_when_it_runs() {
        let script = include_str!("../build.rs");
        assert!(!script.contains(concat!("env!(", "\"CARGO_MANIFEST_DIR\")")), "build.rs bakes in the checkout path");
        assert!(script.contains("var_os(\"CARGO_MANIFEST_DIR\")"));
    }

    #[test]
    fn files_no_checkout_tracks_and_test_modules_are_not_inputs() {
        for name in [".DS_Store", ".lib.rs.swp", "lib.rs~", "#lib.rs#", "tests.rs", "stages_tests.rs"] {
            assert!(!is_input(name), "{name}");
        }
        for name in ["lib.rs", "build_id.rs", "given.tsv", "manifest.json", "testing.rs", "tests_helper.rs"] {
            assert!(is_input(name), "{name}");
        }
    }

    #[test]
    fn the_same_sources_anywhere_give_the_same_id_and_any_change_a_new_one() {
        let (base, to) = copy();
        let id = build_id(&to).unwrap();
        assert_eq!(id, crate::BUILD_ID, "another checkout path, the same sources");
        assert_eq!(build_id(&to).unwrap(), id, "computed again");

        // Not inputs: a test, a test-only module, a file no checkout tracks, a manifest's license
        // line, the workspace's members.
        std::fs::write(to.join("gate-core/tests/stages.rs"), "// changed\n").unwrap();
        std::fs::write(to.join("gate-core/src/stages_tests.rs"), "// a test-only module\n").unwrap();
        std::fs::write(to.join("gate-core/src/.DS_Store"), "finder").unwrap();
        std::fs::write(to.join("gate-core/data/names/given.tsv~"), "backup").unwrap();
        // What the export does to the workspace manifest (another license, fewer members), done to
        // whatever this checkout's says: the monorepo's (UNLICENSED, gate-server a member) or the
        // exported tree's (Apache-2.0, without it).
        let manifest = std::fs::read_to_string(to.join("Cargo.toml")).unwrap();
        let replace_line = |text: &str, key: &str, with: &str| -> String {
            text.split('\n')
                .map(|l| if l.trim_start().strip_prefix(key).is_some_and(|r| r.trim_start().starts_with('=')) { with.to_string() } else { l.to_string() })
                .collect::<Vec<_>>()
                .join("\n")
        };
        let other_license = if manifest.contains("license = \"MIT-0\"") { "license = \"0BSD\"" } else { "license = \"MIT-0\"" };
        let relicensed = replace_line(&manifest, "license", other_license);
        assert_ne!(relicensed, manifest, "the workspace manifest names its license");
        let exported = replace_line(&relicensed, "members", "members = [\"gate-core\"]");
        assert_ne!(exported, relicensed, "the workspace manifest lists its members");
        std::fs::write(to.join("Cargo.toml"), &exported).unwrap();
        assert_eq!(build_id(&to).unwrap(), id);

        // Inputs: a source file, the rule data, the build script, either manifest's other lines,
        // a new source file.
        let mut seen = std::collections::BTreeSet::from([id.clone()]);
        type Edit = (&'static str, fn(&str) -> String);
        let edits: [Edit; 5] = [
            ("gate-core/src/lib.rs", |s| s.replacen("gate-core/", "gate-core /", 1)),
            ("gate-core/data/names/flags.tsv", |s| format!("{s}\n")),
            ("gate-core/build.rs", |s| format!("{s}// x\n")),
            ("gate-core/Cargo.toml", |s| s.replacen("regex = \"1\"", "regex = \"1.11\"", 1)),
            ("Cargo.toml", |s| s.replacen("version = \"", "version = \"9", 1)),
        ];
        for (name, edit) in edits {
            let path = to.join(name);
            let before = std::fs::read_to_string(&path).unwrap();
            let after = edit(&before);
            assert_ne!(after, before, "{name}: the edit changes it");
            std::fs::write(&path, after).unwrap();
            let changed = build_id(&to).unwrap();
            assert!(seen.insert(changed), "{name}: a change gives a new id");
            std::fs::write(&path, before).unwrap();
            assert_eq!(build_id(&to).unwrap(), build_id(&to).unwrap());
        }
        std::fs::write(to.join("gate-core/src/new.rs"), "").unwrap();
        assert!(seen.insert(build_id(&to).unwrap()), "a new source file is an input");
        std::fs::remove_file(to.join("gate-core/src/new.rs")).unwrap();
        // Without the workspace manifest (a packaged crate's build): its own id, still a digest.
        std::fs::remove_file(to.join("Cargo.toml")).unwrap();
        assert!(seen.insert(build_id(&to).unwrap()));
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn manifests_are_read_as_the_wasm_stamp_reads_them() {
        let text = "[workspace]\nresolver = \"2\"\nmembers = [\n  \"a\",\n  \"b\",\n]\ndefault-members = [\"a\"]\n\n[workspace.package]\nversion = \"0.3.0\"\nlicense = \"X\"\n[[bench]]\nmembers = [\"kept\"]\n";
        assert_eq!(manifest_for_id(text), "[workspace]\nresolver = \"2\"\n\n[workspace.package]\nversion = \"0.3.0\"\n[[bench]]\nmembers = [\"kept\"]\n");
        // `license-file` is another key; a `members` outside `[workspace]` stays.
        assert_eq!(manifest_for_id("license-file = \"L\"\n[package]\nmembers = []\n"), "license-file = \"L\"\n[package]\nmembers = []\n");
    }
}
