//! The hook gives up on the key after its open budget and exits (`quis::memory::open_within`):
//! [`aam_core::memory::key::abandon`] then kills every `security` run in flight with its children
//! (each run is its own process group), starts no more, and no key file is made in their place.
//! Its own test binary: abandonment is for the rest of the process.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use aam_core::memory::{self, KeySource, MemoryError};

fn alive(pid: i32) -> bool {
    // SAFETY: signal 0 only checks that the process exists.
    unsafe { libc::kill(pid, 0) == 0 }
}

fn read_pid(path: &Path) -> i32 {
    let started = Instant::now();
    loop {
        if let Ok(text) = std::fs::read_to_string(path) {
            if let Ok(pid) = text.trim().parse() {
                return pid;
            }
        }
        assert!(started.elapsed() < Duration::from_secs(60), "the stub never started");
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn abandoning_kills_every_security_run_with_its_children_and_makes_no_key_file() {
    let root = std::env::temp_dir().join(format!("aam-key-abandon-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let keychain = root.join("login.keychain-db");
    std::fs::write(&keychain, b"kych").unwrap();
    let stub = root.join("security");
    std::fs::write(
        &stub,
        format!(
            "#!/bin/sh\ncase \"$1\" in\n\
             default-keychain) printf '    \"%s\"\\n' '{keychain}';;\n\
             find-generic-password) echo $$ > '{root}/sh.pid'; sleep 30 & echo $! > '{root}/sleep.pid'; wait;;\n\
             *) exit 1;;\nesac\n",
            keychain = keychain.display(),
            root = root.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&stub, std::fs::Permissions::from_mode(0o700)).unwrap();
    let file: PathBuf = root.join("key");
    let source = KeySource::Keychain { program: stub, service: "test.aam-jm".into(), file: file.clone() };
    let opening = {
        let source = source.clone();
        std::thread::spawn(move || source.load_or_create())
    };
    let sh = read_pid(&root.join("sh.pid"));
    let sleep = read_pid(&root.join("sleep.pid"));
    assert!(alive(sh) && alive(sleep));
    let abandoned = Instant::now();
    memory::key::abandon();
    assert_eq!(opening.join().unwrap(), Err(MemoryError::Abandoned));
    assert!(abandoned.elapsed() < Duration::from_secs(2), "not left to its 3 s timeout");
    let started = Instant::now();
    while alive(sh) || alive(sleep) {
        assert!(started.elapsed() < Duration::from_secs(20), "a security run outlived the abandonment: sh {} sleep {}", alive(sh), alive(sleep));
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(!file.exists(), "no key file in the abandoned key's place");
    // Nothing more is started.
    std::fs::remove_file(root.join("sh.pid")).unwrap();
    assert_eq!(source.load_or_create(), Err(MemoryError::Abandoned));
    assert!(!root.join("sh.pid").exists());
    let _ = std::fs::remove_dir_all(&root);
}
