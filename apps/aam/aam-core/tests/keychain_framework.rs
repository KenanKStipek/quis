//! The no-UI check against the real Security framework and the real `/usr/bin/security`, on
//! scratch keychains only (macOS; `#[ignore]`d: run by hand, never by a suite). It refuses to run
//! unless `HOME` is a scratch directory (not the user's own), so the user's preferences, login
//! keychain and item are never read or written. It makes a keychain in that HOME, sets it as the
//! scratch HOME's default, and checks: unlocked, the key goes in it and comes back; locked, the
//! check says so before any item call (it panics first if not), and the key file serves. No call
//! here can show UI: `create-keychain -p`, `default-keychain -s`, `lock-keychain`, `delete-keychain`
//! with explicit paths and passwords, and the check itself.
//!
//! Run it with the test binary directly, so cargo keeps its own HOME:
//! `env -i HOME=$(mktemp -d) PATH=/usr/bin:/bin <target>/deps/keychain_framework-* --ignored`

#![cfg(target_os = "macos")]

use std::path::{Path, PathBuf};
use std::process::Command;

use aam_core::memory::key::SECURITY_PROGRAM;
use aam_core::memory::{KeyPlace, KeySource, NoKeychain};

fn security(home: &Path, args: &[&str]) {
    let out = Command::new(SECURITY_PROGRAM).args(args).env_clear().env("HOME", home).env("PATH", "/usr/bin:/bin").output().unwrap();
    assert!(out.status.success(), "security {args:?}: {}", String::from_utf8_lossy(&out.stderr));
}

fn passwd_home() -> PathBuf {
    // SAFETY: getpwuid's result is read at once, before any other passwd call.
    unsafe {
        let pw = libc::getpwuid(libc::geteuid());
        assert!(!pw.is_null());
        PathBuf::from(std::ffi::CStr::from_ptr((*pw).pw_dir).to_str().unwrap())
    }
}

#[test]
#[ignore = "real Security framework on scratch keychains; run by hand with a scratch HOME"]
fn the_check_against_the_real_framework_on_scratch_keychains() {
    let home = PathBuf::from(std::env::var("HOME").expect("HOME"));
    assert!(home.is_absolute() && home != passwd_home(), "refused: HOME must be a scratch directory, not the user's own");
    assert!(home.join("Library").symlink_metadata().is_err(), "refused: HOME must be a fresh scratch directory");
    let store = home.join("store");
    std::fs::create_dir_all(&store).unwrap();
    let source = KeySource::keychain(store.join("key"));

    // No default keychain under a scratch HOME (the incident): the file, nothing asked.
    assert_eq!(source.keychain_state(), Some(Err(NoKeychain::NoDefault)));

    // A keychain of this scratch HOME, its default, unlocked.
    std::fs::create_dir_all(home.join("Library/Keychains")).unwrap();
    // Where `default-keychain -s` writes; without it the setting is silently dropped.
    std::fs::create_dir_all(home.join("Library/Preferences")).unwrap();
    let keychain = home.join("Library/Keychains/scratch.keychain-db");
    let path = keychain.to_str().unwrap();
    security(&home, &["create-keychain", "-p", "scratch-CANARY", path]);
    security(&home, &["default-keychain", "-d", "user", "-s", path]);
    assert!(home.join("Library/Preferences/com.apple.security.plist").is_file(), "the default is the scratch HOME's own");
    security(&home, &["unlock-keychain", "-p", "scratch-CANARY", path]);
    // The framework rereads the keychain preferences at most every 30 s (DLDbListCFPref).
    std::thread::sleep(std::time::Duration::from_secs(31));
    let named = std::fs::canonicalize(&keychain).unwrap();
    assert_eq!(source.keychain_state().map(|s| s.map(|p| std::fs::canonicalize(p).unwrap())), Some(Ok(named)), "unlocked and ours");
    let (key, place) = source.load_or_create().unwrap();
    assert_eq!(place, KeyPlace::Keychain);
    assert_eq!(source.load_or_create().unwrap(), (key, KeyPlace::Keychain));
    assert!(!store.join("key").exists());

    // Locked: said before any item call; the file serves.
    security(&home, &["lock-keychain", path]);
    let state = source.keychain_state();
    if state != Some(Err(NoKeychain::Locked)) {
        panic!("a locked keychain was not seen as locked ({state:?}); stopping before any item call");
    }
    let (file_key, place) = source.load_or_create().unwrap();
    assert_eq!(place, KeyPlace::File);
    assert_ne!(file_key, key);
    assert_eq!(source.exists(), Some(KeyPlace::File));

    // Unlocked again: the item is still there; deleted with the file.
    security(&home, &["unlock-keychain", "-p", "scratch-CANARY", path]);
    assert_eq!(source.load_or_create().unwrap(), (key, KeyPlace::Keychain));
    assert_eq!(source.delete().unwrap(), vec![KeyPlace::Keychain, KeyPlace::File]);
    security(&home, &["delete-keychain", path]);
    assert_eq!(source.keychain_state(), Some(Err(NoKeychain::NoDefault)));
}
