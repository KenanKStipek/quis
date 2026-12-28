//! aam-core's build id ([`crate::BUILD_ID`]): a SHA-256 over the client code that decides an
//! outcome besides gate-core (whose own id, `gate_core::BUILD_ID`, is beside it in judgment
//! memory's local vector). `build.rs` computes it (this file is included there too) and the crate
//! embeds it, so a quis that judges differently judges again what it remembered; the same sources
//! give the same id wherever the checkout is.
//!
//! **The inputs**, paths relative to `apps/`:
//! - aam-core's manifest, build script, built-in circuits and non-test sources (`src/`: the engine
//!   adapter, the hosted merge, its probes and piece splitting, members, the pipeline, the circuit
//!   stage, the record format);
//! - the circuit runner: am-circuit's manifest, non-test sources and built-in circuits;
//! - quis's reading of the gate's answers: quis-cli's `src/wire.rs` (`parse_result` and the
//!   stream's event names) and `src/sse.rs` (the event-stream reader). A verdict quis remembers
//!   from the hosted gate is what these read, so a fix to them judges again too (quis passes
//!   `aam_core::BUILD_ID` as the client build, which the hosted key names). Its transport and
//!   retries (`src/hosted.rs`, half of it tests) are not: a refusal is never remembered;
//! - the workspace manifest (`aam/Cargo.toml`: profiles, overflow checks);
//! - the locked closure of aam-core's `[dependencies]` and `[build-dependencies]` in
//!   `aam/Cargo.lock`, path dependencies (gate-core, am-circuit) followed into their own: every
//!   crate the engine and the runner compile in (`regex`, the Unicode tables, electricity's git
//!   revision), one `name version source checksum` line each. The closure follows the lock's own
//!   dependency lists, so it may hold more than the engine runs (electricity's crates bring part of
//!   a web stack); a lock change only quis's transport sees (reqwest, axum) doesn't move it.
//!
//! - the toolchain: `$RUSTC -vV` (the compiler's release, commit and LLVM, and the host), since the
//!   engine calls std's Unicode classification (`is_alphanumeric`, `to_lowercase`, …), whose tables
//!   move with Rust releases, and the release builds with an unpinned `stable`.
//!
//! A file is an input unless no checkout tracks it (a dotfile, `name~`, `#name#`) or it is a
//! test-only module (`tests.rs`, `*_tests.rs`), as gate-core's id. A manifest is read without its
//! `license =` lines (the export rewrites them). Lines are `path NUL sha256(content) LF`, sorted,
//! then the closure's lines; the id is the SHA-256 of all of it, tagged, in lowercase hex.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use sha2::{Digest, Sha256};

/// The inputs, relative to `apps/`; a directory is read whole.
pub const INPUTS: [&str; 10] = [
    "aam/Cargo.toml",
    "aam/aam-core/Cargo.toml",
    "aam/aam-core/build.rs",
    "aam/aam-core/circuits",
    "aam/aam-core/src",
    "gate/am-circuit/Cargo.toml",
    "gate/am-circuit/circuits",
    "gate/am-circuit/src",
    "cli/src/wire.rs",
    "cli/src/sse.rs",
];

/// The lockfile whose closure of aam-core is an input, relative to `apps/`.
pub const LOCK: &str = "aam/Cargo.lock";

/// Whether a file named `name` (no directory) is an input: not untracked noise and not a
/// test-only module.
pub fn is_input(name: &str) -> bool {
    !(name.starts_with('.') || name.ends_with('~') || name.starts_with('#') || name == "tests.rs" || name.ends_with("_tests.rs"))
}

/// A manifest without its `license =` lines.
pub fn manifest_for_id(text: &str) -> String {
    text.split('\n')
        .filter(|l| !l.trim_start().strip_prefix("license").is_some_and(|rest| rest.trim_start().starts_with('=')))
        .collect::<Vec<_>>()
        .join("\n")
}

fn walk(apps: &Path, rel: &str, out: &mut Vec<String>) -> std::io::Result<()> {
    let abs = apps.join(rel);
    if abs.is_file() {
        out.push(rel.to_string());
        return Ok(());
    }
    if !abs.is_dir() {
        return Ok(());
    }
    for entry in std::fs::read_dir(&abs)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        let child = format!("{rel}/{name}");
        if entry.path().is_dir() {
            if !name.starts_with('.') {
                walk(apps, &child, out)?;
            }
        } else if is_input(&name) {
            out.push(child);
        }
    }
    Ok(())
}

/// The input files under `apps`, relative to it with `/`, sorted.
pub fn input_files(apps: &Path) -> std::io::Result<Vec<String>> {
    let mut out = Vec::new();
    for input in INPUTS {
        walk(apps, input, &mut out)?;
    }
    out.sort();
    Ok(out)
}

/// One `[[package]]` of a Cargo.lock.
#[derive(Debug, Clone, Default)]
pub struct Locked {
    pub name: String,
    pub version: String,
    pub source: Option<String>,
    pub checksum: Option<String>,
    pub dependencies: Vec<String>,
}

fn quoted(value: &str) -> Option<String> {
    value.trim().strip_prefix('"')?.strip_suffix('"').map(str::to_string)
}

/// The packages of a Cargo.lock (the fields this needs).
pub fn parse_lock(text: &str) -> Vec<Locked> {
    let mut packages = Vec::new();
    let mut current: Option<Locked> = None;
    let mut in_deps = false;
    for line in text.lines() {
        let t = line.trim();
        if in_deps {
            if t.starts_with(']') {
                in_deps = false;
            } else if let (Some(dep), Some(p)) = (quoted(t.trim_end_matches(',')), current.as_mut()) {
                p.dependencies.push(dep);
            }
            continue;
        }
        if t.starts_with('[') {
            packages.extend(current.take());
            if t == "[[package]]" {
                current = Some(Locked::default());
            }
            continue;
        }
        let (Some(p), Some((key, value))) = (current.as_mut(), t.split_once('=')) else { continue };
        match key.trim() {
            "name" => p.name = quoted(value).unwrap_or_default(),
            "version" => p.version = quoted(value).unwrap_or_default(),
            "source" => p.source = quoted(value),
            "checksum" => p.checksum = quoted(value),
            "dependencies" => {
                let v = value.trim();
                if v.starts_with('[') && v.ends_with(']') {
                    p.dependencies.extend(v[1..v.len() - 1].split(',').filter_map(quoted));
                } else {
                    in_deps = true;
                }
            }
            _ => {}
        }
    }
    packages.extend(current);
    packages
}

/// The crate names a manifest depends on in `[dependencies]` and `[build-dependencies]` (any
/// target), `name = …` lines or `[dependencies.name]` tables.
pub fn manifest_dependencies(text: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let mut table = String::new();
    let deps = |t: &str| t == "dependencies" || t == "build-dependencies" || (t.starts_with("target.") && (t.ends_with(".dependencies") || t.ends_with(".build-dependencies")));
    for line in text.lines() {
        let t = line.trim();
        if t.starts_with('#') || t.is_empty() {
            continue;
        }
        if let Some(inner) = t.strip_prefix('[').and_then(|x| x.strip_suffix(']')) {
            table = inner.trim().to_string();
            for prefix in ["dependencies.", "build-dependencies."] {
                if let Some(name) = table.strip_prefix(prefix) {
                    out.insert(name.trim_matches('"').to_string());
                }
            }
            continue;
        }
        if deps(&table) {
            if let Some((key, _)) = t.split_once('=') {
                let key = key.trim().trim_matches('"');
                out.insert(key.split('.').next().unwrap_or(key).trim().to_string());
            }
        }
    }
    out
}

/// Every package reachable from `member`'s dependencies named in `names` (its lock entry lists
/// dev-dependencies too), path packages followed, as sorted `name version source checksum` lines.
pub fn closure(lock: &[Locked], member: &str, names: &BTreeSet<String>) -> Result<Vec<String>, String> {
    let mut by_name: BTreeMap<&str, Vec<&Locked>> = BTreeMap::new();
    for p in lock {
        by_name.entry(p.name.as_str()).or_default().push(p);
    }
    let find = |spec: &str| -> Result<&Locked, String> {
        let mut parts = spec.splitn(3, ' ');
        let name = parts.next().unwrap_or_default();
        let version = parts.next();
        let source = parts.next().map(|s| s.trim_start_matches('(').trim_end_matches(')'));
        let found: Vec<&Locked> = by_name
            .get(name)
            .into_iter()
            .flatten()
            .copied()
            .filter(|p| version.is_none_or(|v| p.version == v) && source.is_none_or(|s| p.source.as_deref() == Some(s)))
            .collect();
        match found.as_slice() {
            [one] => Ok(one),
            [] => Err(format!("Cargo.lock has no package {spec:?}")),
            _ => Err(format!("Cargo.lock has several packages {spec:?}")),
        }
    };
    let roots: Vec<&Locked> = by_name.get(member).into_iter().flatten().copied().filter(|p| p.source.is_none()).collect();
    let [root] = roots.as_slice() else { return Err(format!("Cargo.lock has no single package {member:?}")) };
    let mut stack: Vec<&Locked> = Vec::new();
    for spec in &root.dependencies {
        if names.contains(spec.split(' ').next().unwrap_or_default()) {
            stack.push(find(spec)?);
        }
    }
    let mut seen = BTreeSet::new();
    let mut lines = BTreeSet::new();
    while let Some(p) = stack.pop() {
        if !seen.insert((p.name.clone(), p.version.clone(), p.source.clone())) {
            continue;
        }
        lines.insert(format!("{} {} {} {}", p.name, p.version, p.source.as_deref().unwrap_or("path"), p.checksum.as_deref().unwrap_or("")));
        for dep in &p.dependencies {
            stack.push(find(dep)?);
        }
    }
    Ok(lines.into_iter().collect())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The compiler as `$RUSTC -vV` names it, its lines joined by ` | ` (a `cargo:rustc-env` value is
/// one line); `unknown` when it can't be run. Cargo reruns the build script when the compiler
/// changes.
pub fn toolchain_text(rustc: &std::ffi::OsStr) -> String {
    std::process::Command::new(rustc)
        .arg("-vV")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().replace('\n', " | "))
        .unwrap_or_else(|| "unknown".into())
}

/// The build id of the sources under `apps` (the directory holding `aam/` and `gate/`), built by
/// the compiler `toolchain` names ([`toolchain_text`]).
pub fn build_id(apps: &Path, toolchain: &str) -> Result<String, String> {
    let mut hash = Sha256::new();
    hash.update(b"aam-core-build/1\n");
    hash.update(format!("toolchain\0{}\n", hex(&Sha256::digest(toolchain.as_bytes()))));
    for name in input_files(apps).map_err(|e| format!("reading the inputs: {e}"))? {
        let data = std::fs::read(apps.join(&name)).map_err(|e| format!("{name}: {e}"))?;
        let content = if name.ends_with("Cargo.toml") { manifest_for_id(&String::from_utf8_lossy(&data)).into_bytes() } else { data };
        hash.update(format!("{name}\0{}\n", hex(&Sha256::digest(&content))));
    }
    match std::fs::read_to_string(apps.join(LOCK)) {
        Ok(text) => {
            let lock = parse_lock(&text);
            let manifest = std::fs::read_to_string(apps.join("aam/aam-core/Cargo.toml")).map_err(|e| format!("aam-core/Cargo.toml: {e}"))?;
            for line in closure(&lock, "aam-core", &manifest_dependencies(&manifest))? {
                hash.update(format!("{line}\n"));
            }
        }
        // A packaged crate has no workspace lock: its id names the sources alone.
        Err(_) => hash.update(b"no lock\n"),
    }
    Ok(hex(&hash.finalize()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn apps() -> std::path::PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
    }

    /// The compiler the build script ran (`$RUSTC -vV`, as it embedded it).
    const TOOLCHAIN: &str = env!("AAM_CORE_TOOLCHAIN");

    /// The embedded id is the digest of the sources as they are now, under this compiler.
    #[test]
    fn the_embedded_id_is_the_digest_of_the_sources() {
        assert_eq!(crate::BUILD_ID, build_id(&apps(), TOOLCHAIN).unwrap());
        assert_eq!(crate::BUILD_ID.len(), 64);
    }

    /// The build script reads the compiler (`$RUSTC -vV`: its release, commit, LLVM and host), and
    /// another compiler moves the id: std's Unicode tables, which the engine classifies text by,
    /// change with Rust releases.
    #[test]
    fn the_toolchain_is_in_the_id() {
        assert!(TOOLCHAIN.starts_with("rustc "), "{TOOLCHAIN}");
        for field in [" | binary: rustc | ", " | commit-hash: ", " | host: ", " | release: ", " | LLVM version: "] {
            assert!(TOOLCHAIN.contains(field), "{field}: {TOOLCHAIN}");
        }
        assert_eq!(toolchain_text(std::ffi::OsStr::new("/nonexistent/rustc")), "unknown");
        let now = build_id(&apps(), TOOLCHAIN).unwrap();
        let newer = TOOLCHAIN.replacen("release: ", "release: 9", 1);
        assert_ne!(build_id(&apps(), &newer).unwrap(), now, "another release");
        assert_ne!(build_id(&apps(), &TOOLCHAIN.replacen("commit-hash: ", "commit-hash: 0", 1)).unwrap(), now, "another commit");
        assert_eq!(build_id(&apps(), TOOLCHAIN).unwrap(), now);
    }

    /// The circuit runner's sources, the merge's, quis's reading of the gate's answers
    /// (quis-cli's `parse_result` and its event-stream reader) and the engine's crates are inputs;
    /// tests aren't.
    #[test]
    fn the_inputs_are_the_deciding_code() {
        let files = input_files(&apps()).unwrap();
        for must in [
            "aam/aam-core/src/hosted.rs",
            "aam/aam-core/src/engine.rs",
            "aam/aam-core/src/circuit/mod.rs",
            "gate/am-circuit/src/run.rs",
            "gate/am-circuit/circuits/segment.v1.yml",
            "cli/src/wire.rs",
            "cli/src/sse.rs",
        ] {
            assert!(files.iter().any(|f| f == must), "{must}");
        }
        assert!(!files.iter().any(|f| f.ends_with("/tests.rs") || f.contains("/tests/")), "{files:?}");
        // quis-cli's transport and its tests are not: an edit there judges nothing again.
        assert!(!files.iter().any(|f| f == "cli/src/hosted.rs"), "{files:?}");
        let lock = parse_lock(&std::fs::read_to_string(apps().join(LOCK)).unwrap());
        let manifest = std::fs::read_to_string(apps().join("aam/aam-core/Cargo.toml")).unwrap();
        let lines = closure(&lock, "aam-core", &manifest_dependencies(&manifest)).unwrap();
        for must in ["regex ", "gate-core ", "am-circuit ", "electricity-vm ", "unicode-normalization "] {
            assert!(lines.iter().any(|l| l.starts_with(must)), "{must}: {lines:?}");
        }
        for never in ["reqwest ", "axum "] {
            assert!(!lines.iter().any(|l| l.starts_with(never)), "{never}");
        }
    }

    /// A change to any input moves the id; the same inputs elsewhere give the same id.
    #[test]
    fn a_change_to_the_deciding_code_moves_the_id() {
        let base = std::env::temp_dir().join(format!("aam-core-build-id-{}-{:?}", std::process::id(), std::thread::current().id()));
        let _ = std::fs::remove_dir_all(&base);
        let to = base.join("apps");
        let mut all = input_files(&apps()).unwrap();
        all.push(LOCK.to_string());
        for name in &all {
            let target = to.join(name);
            std::fs::create_dir_all(target.parent().unwrap()).unwrap();
            std::fs::copy(apps().join(name), target).unwrap();
        }
        let id = build_id(&to, TOOLCHAIN).unwrap();
        assert_eq!(id, crate::BUILD_ID, "another checkout path, the same sources");
        for (file, edit) in [
            ("aam/aam-core/src/hosted.rs", "\n// a merge fix\n"),
            ("gate/am-circuit/src/run.rs", "\n// a runner fix\n"),
            ("aam/aam-core/circuits/segment.v1.yml", "\n# edited\n"),
            // A fix to how quis reads a hosted verdict judges its hosted records again.
            ("cli/src/wire.rs", "\n// a parse fix\n"),
            ("cli/src/sse.rs", "\n// a stream reader fix\n"),
        ] {
            let path = to.join(file);
            let before = std::fs::read(&path).unwrap();
            let mut after = before.clone();
            after.extend_from_slice(edit.as_bytes());
            std::fs::write(&path, &after).unwrap();
            assert_ne!(build_id(&to, TOOLCHAIN).unwrap(), id, "{file}");
            std::fs::write(&path, &before).unwrap();
        }
        // A locked crate the engine compiles in moves it; one only quis's transport uses doesn't.
        let lock_path = to.join(LOCK);
        let lock = std::fs::read_to_string(&lock_path).unwrap();
        let bump = |text: &str, name: &str| {
            let at = text.find(&format!("name = \"{name}\"\nversion = \"")).unwrap();
            let checksum = text[at..].find("checksum = \"").unwrap() + at + 12;
            let mut s = text.to_string();
            s.replace_range(checksum..checksum + 1, if &text[checksum..checksum + 1] == "0" { "1" } else { "0" });
            s
        };
        std::fs::write(&lock_path, bump(&lock, "regex")).unwrap();
        assert_ne!(build_id(&to, TOOLCHAIN).unwrap(), id, "regex");
        std::fs::write(&lock_path, bump(&lock, "reqwest")).unwrap();
        assert_eq!(build_id(&to, TOOLCHAIN).unwrap(), id, "reqwest");
        // A git dependency's revision is in its `source` line only (no checksum): another
        // revision of electricity's VM moves the id.
        let at = lock.find("name = \"electricity-vm\"\nversion = \"").unwrap();
        let rev = lock[at..].find("#").unwrap() + at + 1;
        let mut moved = lock.clone();
        moved.replace_range(rev..rev + 1, if &lock[rev..rev + 1] == "0" { "1" } else { "0" });
        assert!(lock[at..].starts_with("name = \"electricity-vm\"") && moved != lock);
        std::fs::write(&lock_path, &moved).unwrap();
        assert_ne!(build_id(&to, TOOLCHAIN).unwrap(), id, "electricity-vm's git revision");
        std::fs::write(&lock_path, &lock).unwrap();
        // A test module is not an input.
        std::fs::write(to.join("aam/aam-core/src/circuit/tests.rs"), "// a test").unwrap();
        assert_eq!(build_id(&to, TOOLCHAIN).unwrap(), id);
        let _ = std::fs::remove_dir_all(&base);
    }
}
