//! `quis memory status|clear`: judgment memory (`crate::memory`). `status` prints counts only:
//! where the store is, whether it is on, where the key is, and how many conversations and
//! records each integration has; it opens no record. `clear` deletes every conversation, the key
//! (the Keychain item and the key file) and the directory.
//!
//! `quis memory integration-key --protocol aam-jm-key/1 --dir <abs>` (hidden, for integrations only:
//! aam-pi, in Node, which can't make the in-process no-UI check): the key of the store in `dir`,
//! wherever quis keeps it (the login Keychain only when that needs no dialog, else the 0600 key
//! file; reconciled as every quis run reconciles), printed as one line on stdout,
//! `aam-jm-key/1 <keychain|file> <64 hex>`. The key travels only on that pipe, never in an argument
//! or a log; anything else (another protocol, a directory that isn't absolute or private) prints
//! nothing on stdout. It adds no power: a process of the user can already read the Keychain item
//! through `security` without a prompt, or the key file.

use aam_core::memory::{KeySource, NoKeychain};

use crate::config::Overrides;

#[derive(Debug, clap::Args)]
pub struct Args {
    #[command(subcommand)]
    pub action: Action,
}

#[derive(Debug, Clone, clap::Subcommand)]
pub enum Action {
    /// Where it is, whether it is on, and how much it holds, in counts
    Status,
    /// Delete all of it: the fingerprints, their key and the folder
    Clear,
    /// For integrations: the key of the store in `--dir`, in the versioned protocol (one line).
    #[command(hide = true)]
    IntegrationKey {
        /// The protocol the integration speaks: [`KEY_PROTOCOL`] only.
        #[arg(long)]
        protocol: String,
        /// The store's directory (absolute; made 0700, refused if others can read it).
        #[arg(long)]
        dir: std::path::PathBuf,
    },
}

/// The protocol of `quis memory integration-key`. An integration's byte check looks for this string
/// in quis's binary before it runs it: only a quis that has the subcommand holds it, and the
/// subcommand postdates keychain-quiet, so a quis that could show a keychain dialog is never asked.
pub const KEY_PROTOCOL: &str = "aam-jm-key/1";

/// aam-pi's own key file in the store's directory, used when it finds no quis that speaks
/// [`KEY_PROTOCOL`]: never reconciled (quis's own is `key`), deleted by `quis memory clear`.
pub const PI_KEY_FILE: &str = "pi.key";

/// Delete aam-pi's key file and its temporary files from `dir`: (deleted, failed, first error). A file of
/// that name that holds no key is somebody else's.
fn clear_pi_key(dir: &std::path::Path) -> (usize, usize, Option<std::io::ErrorKind>) {
    let (mut deleted, mut failed, mut first) = (0, 0, None);
    let Ok(entries) = std::fs::read_dir(dir) else { return (0, 0, None) };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        use aam_core::memory::key::{is_a_key, is_a_keys_temporary};
        if name == PI_KEY_FILE && is_a_key(&entry.path()) || name.starts_with(&format!("{PI_KEY_FILE}.tmp-")) && is_a_keys_temporary(&entry.path()) {
            match std::fs::remove_file(entry.path()) {
                Ok(()) => deleted += 1,
                Err(e) => {
                    failed += 1;
                    first.get_or_insert(e.kind());
                }
            }
        }
    }
    (deleted, failed, first)
}

/// Make `dir` (0700) and its missing parents, or check the one that is there, as the store does: a
/// directory of this user's, not a symlink, that others can't read or write (never chmodded).
fn private_dir(dir: &std::path::Path) -> Result<(), aam_core::memory::MemoryError> {
    use aam_core::memory::MemoryError;
    use std::os::unix::fs::{DirBuilderExt, MetadataExt};
    std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir).map_err(|e| MemoryError::Io(e.kind()))?;
    let meta = dir.symlink_metadata().map_err(|e| MemoryError::Io(e.kind()))?;
    // SAFETY: geteuid has no preconditions.
    if !meta.is_dir() || meta.uid() != unsafe { libc::geteuid() } {
        return Err(MemoryError::DirRefused);
    }
    if meta.mode() & 0o077 != 0 {
        return Err(MemoryError::DirNotPrivate);
    }
    Ok(())
}

/// `quis memory integration-key`: the key line on stdout, or nothing there and a reason on stderr.
fn integration_key(protocol: &str, dir: &std::path::Path, env: &dyn Fn(&str) -> Option<String>) -> i32 {
    use std::io::Write;
    if protocol != KEY_PROTOCOL {
        eprintln!("quis: memory integration-key speaks {KEY_PROTOCOL} only");
        return super::EXIT_USAGE;
    }
    if !dir.is_absolute() {
        eprintln!("quis: memory integration-key needs an absolute --dir");
        return super::EXIT_USAGE;
    }
    if let Err(e) = private_dir(dir) {
        eprintln!("quis: {e}");
        return super::EXIT_INTERNAL;
    }
    let source = crate::memory::key_source(dir, env);
    let (mut key, place) = match source.load_or_create() {
        Ok(k) => k,
        Err(e) => {
            eprintln!("quis: {e}");
            return super::EXIT_INTERNAL;
        }
    };
    let place = match place {
        aam_core::memory::KeyPlace::Keychain => "keychain",
        aam_core::memory::KeyPlace::File => "file",
    };
    let mut line = format!("{KEY_PROTOCOL} {place} {}\n", aam_core::memory::format::hex(&key)).into_bytes();
    aam_core::memory::key::wipe(&mut key);
    let mut stdout = std::io::stdout().lock();
    let written = stdout.write_all(&line).and_then(|()| stdout.flush());
    aam_core::memory::key::wipe(&mut line);
    match written {
        Ok(()) => super::EXIT_ALLOW,
        Err(_) => super::EXIT_OUTPUT,
    }
}

/// Why the key isn't in the login Keychain, when quis could have put it there: the off switch, or
/// no default keychain it can use without a dialog. `None` on other systems, in debug builds
/// without a stub, and when the Keychain is used.
fn keychain_unused(key: &KeySource, env: &dyn Fn(&str) -> Option<String>) -> Option<String> {
    if let Some(value) = crate::memory::keychain_off(env) {
        return cfg!(target_os = "macos").then(|| format!("{} is {value}", crate::memory::KEYCHAIN_ENV));
    }
    match key.keychain_state()? {
        Ok(_) => None,
        Err(why) => Some(why.to_string()),
    }
}

fn size(bytes: u64) -> String {
    match bytes {
        b if b >= 1 << 20 => format!("{:.1} MiB", b as f64 / f64::from(1 << 20)),
        b if b >= 1 << 10 => format!("{:.1} KiB", b as f64 / f64::from(1 << 10)),
        b => format!("{b} bytes"),
    }
}

fn conversations(n: u64) -> &'static str {
    if n == 1 {
        "conversation"
    } else {
        "conversations"
    }
}

pub fn exec(args: Args, overrides: &Overrides) -> i32 {
    let env = |name: &str| std::env::var(name).ok();
    // An integration names its store: no configuration is read for it.
    if let Action::IntegrationKey { protocol, dir } = &args.action {
        return integration_key(protocol, dir, &env);
    }
    // As `quis setup … --undo`: an invalid configuration falls back to the defaults (and
    // QUIS_JUDGMENT_MEMORY_DIR), so it never keeps the user from seeing or deleting the store.
    let Some((settings, dir, read)) = crate::memory::configured_dir(overrides) else {
        println!("Memory of what was checked: off (there is no home folder to keep it in; set judgment_memory.dir).");
        return super::EXIT_ALLOW;
    };
    if !read {
        eprintln!("quis: the configuration is invalid (quis judge hello says why); this goes by the default settings");
    }
    let key = crate::memory::key_source(&dir, &env);
    match args.action {
        Action::Status => {
            let on = settings.enabled.unwrap_or(true);
            println!(
                "Memory of what was checked: {} for Claude Code, Codex and pi (never for quis gateway){}.",
                if on { "on" } else { "off" },
                if on { "" } else { ": judgment_memory.enabled is false" }
            );
            println!("  Folder: {}", dir.display());
            let status = aam_core::memory::status(&dir);
            let total: u64 = status.integrations.values().map(|(n, _)| n).sum();
            let each: Vec<String> = status.integrations.iter().map(|(name, (n, _))| format!("{name} {n}")).collect();
            println!(
                "  {total} {}{}, {} records, {}: fingerprints and results only, never text or a real value.",
                conversations(total),
                if each.is_empty() { String::new() } else { format!(" ({})", each.join(", ")) },
                status.records,
                size(status.bytes)
            );
            let keys = key.inventory();
            let in_keychain = keys.keychain == Some(Ok(true));
            println!(
                "  Key: {}.",
                match (in_keychain, keys.file) {
                    (true, _) => "in the login Keychain",
                    (false, true) => "in a file in that folder that only you can read",
                    (false, false) => "none yet",
                }
            );
            if dir.join(PI_KEY_FILE).symlink_metadata().is_ok_and(|m| m.is_file()) {
                println!("  pi has a key of its own there (pi.key), for when it finds no quis that can give it this one.");
            }
            match (&keys.keychain, keys.file) {
                (Some(Ok(true)), true) => println!("  A key file left from a session without the Keychain is still in the folder; the next run removes it."),
                (Some(Ok(false)), true) => println!("  It was made while the login Keychain could not be used; the next run moves it into the Keychain."),
                _ => {}
            }
            if let Some(why) = keychain_unused(&key, &env) {
                println!("  The login Keychain is not used: {why}.");
            }
            println!(
                "  Kept for {} days unused, at most {} in all. Nothing of it leaves this computer. To delete it: quis memory clear.",
                settings.ttl_days,
                size(settings.max_bytes)
            );
            super::EXIT_ALLOW
        }
        Action::Clear => {
            // Everything it can delete is deleted; what it can't is counted and reported at the end.
            // aam-pi's own key file first, so the directory can go once empty.
            let (pi_keys, pi_failed, pi_error) = clear_pi_key(&dir);
            let mut removal = aam_core::memory::clear(&dir, &key);
            removal.failed += pi_failed;
            if removal.first_error.is_none() {
                removal.first_error = pi_error;
            }
            if pi_keys > 0 {
                removal.key.push(aam_core::memory::KeyPlace::File);
            }
            // A Keychain that can't be used without a dialog isn't touched: a key left there is said.
            if let Some(Err(why @ (NoKeychain::Locked | NoKeychain::NotOurs | NoKeychain::Unknown))) = key.keychain_state() {
                println!("The login Keychain was not checked ({why}); a key there, if any, stays until quis memory clear runs when it can be.");
            }
            println!(
                "Deleted what quis remembered of {} {}{}. A quis that runs keeps what it has until it ends.",
                removal.conversations,
                conversations(removal.conversations as u64),
                if removal.key.is_empty() { String::new() } else { " and its key".into() }
            );
            if crate::memory::report_removal("what quis remembers", &removal, &dir) {
                super::EXIT_ALLOW
            } else {
                super::EXIT_INTERNAL
            }
        }
        // Answered above, before any configuration is read.
        Action::IntegrationKey { .. } => super::EXIT_INTERNAL,
    }
}
