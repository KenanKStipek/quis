//! The fingerprint key (`docs/aam-plugin.md` §6): 32 random bytes per machine and
//! user, made once, in the macOS login Keychain or else in a 0600 file.
//!
//! **The Keychain goes through `/usr/bin/security`**, not the Security framework, though the
//! `security-framework` crate is in quis's lock. An item is trusted to the program that made it:
//! one made by quis through the framework would be trusted to that quis binary alone, and an
//! unsigned or ad-hoc signed quis changes identity with every build, so each update would be
//! refused the key (or prompt) and start over. Made by `security`, the item is trusted to
//! `/usr/bin/security`, which any later quis runs, without a prompt (any process of the user can read it that way). The key
//! never appears in an argument: `security -i` reads the command that adds it on stdin, and
//! `find-generic-password -w` writes it to stdout.
//!
//! **Never a dialog** (the incident of 2026-11-17). `security add-generic-password` with no usable
//! default keychain makes macOS ask the logged-in user ("Keychain Not Found … Reset To Defaults",
//! Security's `StorageManager::defaultKeychainUI`), and a locked keychain asks for its password;
//! `security` has no option that forbids either. So before any item call, [`KeySource`] decides
//! without UI whether this user has a usable default keychain ([`usable_keychain`]): one is named
//! (the user's preferences under `HOME`), it is a regular file this user owns, and it is unlocked
//! (Security reports the write bit with the unlock state, so a read-only file still passes and its
//! add fails over to the key file). Then every item call names that keychain, so none falls back to the default
//! keychain's prompts. Otherwise the 0600 file serves, silently, and `quis memory status` says why.
//! The check asks the Security framework in-process, with user interaction turned off, only for the
//! default keychain's path and its lock state (`SecKeychainCopyDomainDefault`, `SecKeychainGetPath`,
//! `SecKeychainGetStatus`: none of them prompts); it never touches an item, so the trust reasoning
//! above is unchanged. The framework is loaded with `dlopen`, so a macOS without those (deprecated)
//! calls means the file, never a quis that won't start.
//!
//! **The test seam:** [`KeySource::Keychain`] names the program and the service. A test passes a
//! stub program and a test-only service; the stub stands in for the whole Keychain, the check
//! included (`<stub> default-keychain -d user`, as `security` prints it), and the framework is asked
//! only when the program is the real [`SECURITY_PROGRAM`]. quis's debug builds never name the real
//! program unless `QUIS_TEST_SECURITY_PROGRAM` names a stub (quis's `memory`), and
//! `QUIS_JUDGMENT_MEMORY_KEYCHAIN=0` keeps any build on the file, so no test reads, writes or
//! deletes the person's item, or makes macOS ask anything.

use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use super::MemoryError;

/// The Keychain item's service.
pub const KEYCHAIN_SERVICE: &str = "app.archangelmichael.judgment-memory";
/// The Keychain item's account.
pub const KEYCHAIN_ACCOUNT: &str = "aam-jm/1";
/// The key file's name in the store's directory.
pub const KEY_FILE: &str = "key";
/// The real `security` program; only with it is the Security framework asked (see the module).
pub const SECURITY_PROGRAM: &str = "/usr/bin/security";
/// The longest keychain path passed on (`security -i` reads lines of at most 4096 bytes).
const MAX_KEYCHAIN_PATH: usize = 1024;
/// How long a `security` call may take: a locked Keychain in a session without a window server
/// can't ask, and must not hang.
pub const SECURITY_TIMEOUT: Duration = Duration::from_secs(3);

/// The process groups of the `security` runs in flight: each run is its own group, so killing it
/// takes whatever it started too.
static RUNNING: Mutex<Vec<i32>> = Mutex::new(Vec::new());
/// Set by [`abandon`]: no more `security` runs, and no key file in an abandoned key's place.
static ABANDONED: AtomicBool = AtomicBool::new(false);
/// Set while this process checks for a usable keychain and once it found one (cleared when the
/// check says no): opening the key then takes `security` runs, so the hook may wait a little longer
/// for it (`quis::memory::open_within`). Without a keychain the hook's budget stays short.
static KEYCHAIN_IN_USE: AtomicBool = AtomicBool::new(false);

/// Give up on the key for the rest of this process: kill every `security` run in flight with its
/// children and start no more; an opening in progress ends with [`MemoryError::Abandoned`] instead
/// of making a key file. The hook calls it when its open budget runs out, just before it answers
/// and exits, so no `security` is left behind (an orphan waiting on a keychain prompt).
pub fn abandon() {
    ABANDONED.store(true, Ordering::SeqCst);
    for group in RUNNING.lock().unwrap_or_else(|e| e.into_inner()).drain(..) {
        // SAFETY: kill(2) on a process group this process made; a gone group is ESRCH, ignored.
        unsafe { libc::kill(-group, libc::SIGKILL) };
    }
}

/// Whether this process is checking for, or found, a usable keychain for the key (so opening it
/// runs `security`).
pub fn keychain_in_use() -> bool {
    KEYCHAIN_IN_USE.load(Ordering::SeqCst)
}

/// Where the key comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeySource {
    /// The login Keychain through `program` (`/usr/bin/security`), the item `service` /
    /// [`KEYCHAIN_ACCOUNT`]; when it is unavailable (locked, no session, not macOS), the file.
    Keychain { program: PathBuf, service: String, file: PathBuf },
    /// The 0600 file only (`O_EXCL`; refused unless a regular 32-byte file the user owns).
    File(PathBuf),
}

/// Where the key was found or made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyPlace {
    Keychain,
    File,
}

/// Where keys are ([`KeySource::inventory`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyInventory {
    /// `None` for [`KeySource::File`]; else whether the usable keychain holds a key, or why it
    /// isn't used.
    pub keychain: Option<Result<bool, NoKeychain>>,
    /// Whether a key file is in the directory.
    pub file: bool,
}

/// Why the Keychain isn't used (the file serves instead).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoKeychain {
    /// This user has no default keychain, or its file is missing (a scratch or unusual `HOME`, a
    /// sandbox): adding an item would make macOS offer to make one.
    NoDefault,
    /// The default keychain isn't a file this user owns, or its path can't be passed on.
    NotOurs,
    /// The default keychain is locked or read-only: using it would ask for its password.
    Locked,
    /// Its state can't be read (the program or the Security framework is unavailable).
    Unknown,
}

impl std::fmt::Display for NoKeychain {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            NoKeychain::NoDefault => "there is no default keychain for this user (under this HOME)",
            NoKeychain::NotOurs => "the default keychain is not a file this user owns",
            NoKeychain::Locked => "the default keychain is locked",
            NoKeychain::Unknown => "the Keychain's state could not be read",
        })
    }
}

impl KeySource {
    /// The real Keychain item, with `file` as the fallback.
    pub fn keychain(file: PathBuf) -> KeySource {
        KeySource::Keychain { program: PathBuf::from(SECURITY_PROGRAM), service: KEYCHAIN_SERVICE.into(), file }
    }

    /// The keychain the item goes in, or why there is none to use; `None` for [`KeySource::File`].
    /// Never shows UI.
    pub fn keychain_state(&self) -> Option<Result<PathBuf, NoKeychain>> {
        match self {
            KeySource::Keychain { program, .. } => Some(usable_keychain(program)),
            KeySource::File(_) => None,
        }
    }

    fn file(&self) -> &Path {
        match self {
            KeySource::Keychain { file, .. } | KeySource::File(file) => file,
        }
    }

    /// The key, made if there is none. The Keychain first, when named; the file when the
    /// Keychain can't be used.
    pub fn load_or_create(&self) -> Result<([u8; 32], KeyPlace), MemoryError> {
        if ABANDONED.load(Ordering::SeqCst) {
            return Err(MemoryError::Abandoned);
        }
        if let KeySource::Keychain { program, service, .. } = self {
            // In use while it is checked and once it is usable; not once the check says no.
            KEYCHAIN_IN_USE.store(true, Ordering::SeqCst);
            let usable = usable_keychain(program);
            if usable.is_err() {
                KEYCHAIN_IN_USE.store(false, Ordering::SeqCst);
            }
            match usable {
                Err(why) => tracing::debug!("the Keychain is not used ({why}); using the judgment-memory key file"),
                Ok(keychain) => match keychain_read(program, service, &keychain) {
                    Ok(Some(key)) => {
                        // The keychain's key wins: a key file left from a locked session goes.
                        if existing_file_key(self.file()).is_some() {
                            remove_key_file(self.file());
                        }
                        return Ok((key, KeyPlace::Keychain));
                    }
                    Ok(None) => {
                        // A key file made while the keychain couldn't be used moves into it, so the
                        // fingerprints made with it stay readable; else a new key.
                        let moving = existing_file_key(self.file());
                        let key = match moving {
                            Some(key) => key,
                            None => random_key()?,
                        };
                        if keychain_add(program, service, &keychain, &key).is_ok() {
                            // Read back: two processes may race to make it; the one stored wins. The
                            // file goes only once the keychain gave a key back.
                            if let Ok(Some(stored)) = keychain_read(program, service, &keychain) {
                                if moving.is_some() {
                                    remove_key_file(self.file());
                                }
                                return Ok((stored, KeyPlace::Keychain));
                            }
                        }
                        tracing::debug!("the Keychain refused the judgment-memory key; using the key file");
                    }
                    Err(()) => tracing::debug!("the Keychain is unavailable; using the judgment-memory key file"),
                },
            }
        }
        // Killed runs read as an unusable keychain: never a key file in an abandoned key's place.
        if ABANDONED.load(Ordering::SeqCst) {
            return Err(MemoryError::Abandoned);
        }
        file_key(self.file()).map(|k| (k, KeyPlace::File))
    }

    /// Delete the key: the Keychain item (when named) and the file. Returns what was deleted.
    pub fn delete(&self) -> Result<Vec<KeyPlace>, MemoryError> {
        let mut deleted = Vec::new();
        if let KeySource::Keychain { program, service, .. } = self {
            if let Ok(keychain) = usable_keychain(program) {
                if keychain_delete(program, service, &keychain) {
                    deleted.push(KeyPlace::Keychain);
                }
            }
        }
        // A folder the person keeps other things in too may hold a `key` of theirs.
        if self.file().symlink_metadata().is_ok() && !is_a_key(self.file()) {
            return Ok(deleted);
        }
        match std::fs::remove_file(self.file()) {
            Ok(()) => deleted.push(KeyPlace::File),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(MemoryError::Io(e.kind())),
        }
        Ok(deleted)
    }

    /// Where keys are (status; no key is read for it): whether the usable keychain holds one (or
    /// why it isn't used), and whether a key file is in the directory.
    pub fn inventory(&self) -> KeyInventory {
        let keychain = match self {
            KeySource::Keychain { program, service, .. } => Some(usable_keychain(program).map(|keychain| {
                run(program, &["find-generic-password", "-a", KEYCHAIN_ACCOUNT, "-s", service], Some(&keychain), None).is_some_and(|(ok, _)| ok)
            })),
            KeySource::File(_) => None,
        };
        KeyInventory { keychain, file: self.file().symlink_metadata().is_ok_and(|m| m.is_file()) }
    }

    /// Whether a key exists (status: counts only; the key itself is never read for it).
    pub fn exists(&self) -> Option<KeyPlace> {
        if let KeySource::Keychain { program, service, .. } = self {
            if let Ok(keychain) = usable_keychain(program) {
                if run(program, &["find-generic-password", "-a", KEYCHAIN_ACCOUNT, "-s", service], Some(&keychain), None).is_some_and(|(ok, _)| ok) {
                    return Some(KeyPlace::Keychain);
                }
            }
        }
        self.file().symlink_metadata().is_ok_and(|m| m.is_file()).then_some(KeyPlace::File)
    }
}

fn random_key() -> Result<[u8; 32], MemoryError> {
    let mut key = [0u8; 32];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut key).map_err(|_| MemoryError::Random)?;
    Ok(key)
}

/// Whether this user has a default keychain quis may use without any UI, and which: named by the
/// user's preferences, a regular file this user owns, unlocked. Asking never shows UI:
/// the real program's answer comes from the Security framework in-process with interaction off
/// (see the module); a stub's from `<stub> default-keychain -d user`.
pub fn usable_keychain(program: &Path) -> Result<PathBuf, NoKeychain> {
    #[cfg(target_os = "macos")]
    if program == Path::new(SECURITY_PROGRAM) {
        return framework::default_keychain(check_keychain_file);
    }
    let (ok, out) = run(program, &["default-keychain", "-d", "user"], None, None).ok_or(NoKeychain::Unknown)?;
    if !ok {
        return Err(NoKeychain::NoDefault);
    }
    let path = parse_default_keychain(&out).ok_or(NoKeychain::NotOurs)?;
    check_keychain_file(&path)?;
    Ok(path)
}

/// The path `security default-keychain` prints: one line, `    "<path>"`.
fn parse_default_keychain(out: &[u8]) -> Option<PathBuf> {
    use std::os::unix::ffi::OsStrExt;
    let text = out.strip_suffix(b"\n").unwrap_or(out);
    let start = text.iter().position(|b| !b.is_ascii_whitespace())?;
    let inner = text[start..].strip_prefix(b"\"")?.strip_suffix(b"\"")?;
    Some(PathBuf::from(std::ffi::OsStr::from_bytes(inner)))
}

/// A keychain file quis may name: an absolute path `security -i` can take (UTF-8, no control
/// character, at most [`MAX_KEYCHAIN_PATH`] bytes), a regular file (after symlinks) this user owns.
fn check_keychain_file(path: &Path) -> Result<(), NoKeychain> {
    let Some(text) = path.to_str() else { return Err(NoKeychain::NotOurs) };
    if !path.is_absolute() || text.len() > MAX_KEYCHAIN_PATH || text.chars().any(char::is_control) {
        return Err(NoKeychain::NotOurs);
    }
    let meta = match std::fs::metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(NoKeychain::NoDefault),
        Err(_) => return Err(NoKeychain::NotOurs),
    };
    // SAFETY: geteuid has no preconditions.
    let uid = unsafe { libc::geteuid() };
    if !meta.is_file() || meta.uid() != uid {
        return Err(NoKeychain::NotOurs);
    }
    Ok(())
}

/// `path` as one argument of a `security -i` line: double-quoted, `\` and `"` escaped (its parser,
/// `split_line`, takes a backslash as "the next character as it is").
fn quoted(path: &Path) -> String {
    let mut out = String::from("\"");
    for c in path.to_string_lossy().chars() {
        if c == '\\' || c == '"' {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('"');
    out
}

/// `kSecUnlockStateStatus | kSecWritePermStatus`: Security reports both for an unlocked keychain
/// (the write bit follows the unlock state), neither for a locked one.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
const UNLOCKED_WRITABLE: u32 = 1 | 4;

/// Whether a keychain status (`SecKeychainGetStatus`) lets quis use it without a password prompt.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn classify(status: u32) -> Result<(), NoKeychain> {
    if status & UNLOCKED_WRITABLE == UNLOCKED_WRITABLE {
        Ok(())
    } else {
        Err(NoKeychain::Locked)
    }
}

/// The two questions the check asks the Security framework (a trait, so a test pins their order).
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
trait Framework {
    /// The user's default keychain's path (`SecKeychainCopyDomainDefault`, `SecKeychainGetPath`).
    fn default_path(&mut self) -> Result<PathBuf, NoKeychain>;
    /// Its status bits (`SecKeychainGetStatus`).
    fn status(&mut self) -> Result<u32, NoKeychain>;
}

/// The path, then `check` on its file, then the lock state: never the status of a keychain that
/// isn't this user's file.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn decide(framework: &mut dyn Framework, check: fn(&Path) -> Result<(), NoKeychain>) -> Result<PathBuf, NoKeychain> {
    let path = framework.default_path()?;
    check(&path)?;
    classify(framework.status()?)?;
    Ok(path)
}

/// The default keychain through the Security framework, loaded with `dlopen` (never linked: a macOS
/// without these deprecated calls means the file, not a quis that can't start). User interaction is
/// off while it asks, and none of the calls prompts anyway: `SecKeychainCopyDomainDefault` reads the
/// preferences, `SecKeychainGetPath` the name, `SecKeychainGetStatus` the lock state.
#[cfg(target_os = "macos")]
mod framework {
    use std::ffi::{c_char, c_void, CStr, OsStr};
    use std::os::unix::ffi::OsStrExt;
    use std::path::{Path, PathBuf};
    use std::sync::{Mutex, OnceLock};

    use super::{Framework, NoKeychain};

    type OSStatus = i32;
    type CFTypeRef = *const c_void;
    /// `kSecPreferencesDomainUser`.
    const DOMAIN_USER: i32 = 0;

    type CopyDomainDefault = unsafe extern "C" fn(i32, *mut CFTypeRef) -> OSStatus;
    type GetPath = unsafe extern "C" fn(CFTypeRef, *mut u32, *mut c_char) -> OSStatus;
    type GetStatus = unsafe extern "C" fn(CFTypeRef, *mut u32) -> OSStatus;
    type GetInteraction = unsafe extern "C" fn(*mut u8) -> OSStatus;
    type SetInteraction = unsafe extern "C" fn(u8) -> OSStatus;
    type Release = unsafe extern "C" fn(CFTypeRef);

    struct Api {
        copy_domain_default: CopyDomainDefault,
        get_path: GetPath,
        get_status: GetStatus,
        get_interaction: GetInteraction,
        set_interaction: SetInteraction,
        release: Release,
    }

    static API: OnceLock<Option<Api>> = OnceLock::new();
    /// One question at a time: user interaction is a process-wide setting.
    static ASKING: Mutex<()> = Mutex::new(());

    fn load() -> Option<Api> {
        // SAFETY: dlopen/dlsym with NUL-terminated names; each symbol is transmuted to the
        // signature Security's and CoreFoundation's headers give it.
        unsafe {
            let security = libc::dlopen(c"/System/Library/Frameworks/Security.framework/Security".as_ptr(), libc::RTLD_LAZY | libc::RTLD_LOCAL);
            let cf = libc::dlopen(c"/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation".as_ptr(), libc::RTLD_LAZY | libc::RTLD_LOCAL);
            if security.is_null() || cf.is_null() {
                return None;
            }
            let sym = |lib: *mut c_void, name: &CStr| {
                let p = libc::dlsym(lib, name.as_ptr());
                (!p.is_null()).then_some(p)
            };
            Some(Api {
                copy_domain_default: std::mem::transmute::<*mut c_void, CopyDomainDefault>(sym(security, c"SecKeychainCopyDomainDefault")?),
                get_path: std::mem::transmute::<*mut c_void, GetPath>(sym(security, c"SecKeychainGetPath")?),
                get_status: std::mem::transmute::<*mut c_void, GetStatus>(sym(security, c"SecKeychainGetStatus")?),
                get_interaction: std::mem::transmute::<*mut c_void, GetInteraction>(sym(security, c"SecKeychainGetUserInteractionAllowed")?),
                set_interaction: std::mem::transmute::<*mut c_void, SetInteraction>(sym(security, c"SecKeychainSetUserInteractionAllowed")?),
                release: std::mem::transmute::<*mut c_void, Release>(sym(cf, c"CFRelease")?),
            })
        }
    }

    /// One check's use of the framework: the default keychain it copied, released once on drop.
    struct Asking<'a> {
        api: &'a Api,
        keychain: CFTypeRef,
    }

    impl Framework for Asking<'_> {
        fn default_path(&mut self) -> Result<PathBuf, NoKeychain> {
            // SAFETY: the calls as their headers declare them; `keychain` is ours to release.
            unsafe {
                if (self.api.copy_domain_default)(DOMAIN_USER, &mut self.keychain) != 0 || self.keychain.is_null() {
                    self.keychain = std::ptr::null();
                    return Err(NoKeychain::NoDefault);
                }
                let mut buf = vec![0u8; super::MAX_KEYCHAIN_PATH + 1];
                let mut len = buf.len() as u32;
                if (self.api.get_path)(self.keychain, &mut len, buf.as_mut_ptr().cast()) == 0 && (len as usize) < buf.len() {
                    Ok(PathBuf::from(OsStr::from_bytes(&buf[..len as usize])))
                } else {
                    Err(NoKeychain::NotOurs)
                }
            }
        }

        fn status(&mut self) -> Result<u32, NoKeychain> {
            if self.keychain.is_null() {
                return Err(NoKeychain::Unknown);
            }
            let mut status: u32 = 0;
            // SAFETY: a keychain reference copied by `default_path` and not yet released.
            match unsafe { (self.api.get_status)(self.keychain, &mut status) } {
                0 => Ok(status),
                _ => Err(NoKeychain::Unknown),
            }
        }
    }

    impl Drop for Asking<'_> {
        fn drop(&mut self) {
            if !self.keychain.is_null() {
                // SAFETY: copied by `default_path`, released exactly once.
                unsafe { (self.api.release)(self.keychain) };
            }
        }
    }

    /// The user's default keychain if it passes `check` and is unlocked ([`super::decide`]).
    pub fn default_keychain(check: fn(&Path) -> Result<(), NoKeychain>) -> Result<PathBuf, NoKeychain> {
        let api = API.get_or_init(load).as_ref().ok_or(NoKeychain::Unknown)?;
        let _one = ASKING.lock().unwrap_or_else(|e| e.into_inner());
        let mut allowed: u8 = 1;
        // SAFETY: the calls as their headers declare them.
        if unsafe { (api.get_interaction)(&mut allowed) != 0 || (api.set_interaction)(0) != 0 } {
            return Err(NoKeychain::Unknown);
        }
        let result = super::decide(&mut Asking { api, keychain: std::ptr::null() }, check);
        // SAFETY: as above; restores what it was.
        unsafe { (api.set_interaction)(allowed) };
        result
    }
}

/// Run `program` with `args`, then `keychain` as the last argument when given, and, if given,
/// `stdin`, within [`SECURITY_TIMEOUT`]: whether it succeeded and its stdout. `None` when it can't
/// be run or takes too long (then killed).
fn run(program: &Path, args: &[&str], keychain: Option<&Path>, stdin: Option<&[u8]>) -> Option<(bool, Vec<u8>)> {
    use std::os::unix::process::CommandExt;
    if ABANDONED.load(Ordering::SeqCst) {
        return None;
    }
    let mut child = Command::new(program)
        .args(args)
        .args(keychain)
        .stdin(if stdin.is_some() { Stdio::piped() } else { Stdio::null() })
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        // Its own process group: a kill reaches whatever it starts too.
        .process_group(0)
        .spawn()
        .ok()?;
    let group = child.id() as i32;
    let kill_group = || {
        // SAFETY: kill(2) on the group this run made.
        unsafe { libc::kill(-group, libc::SIGKILL) };
    };
    RUNNING.lock().unwrap_or_else(|e| e.into_inner()).push(group);
    // Abandoned while it started: it goes at once.
    if ABANDONED.load(Ordering::SeqCst) {
        kill_group();
    }
    let result = wait_for(&mut child, stdin, &kill_group);
    RUNNING.lock().unwrap_or_else(|e| e.into_inner()).retain(|g| *g != group);
    result
}

/// [`run`]'s child: its stdin written, its stdout read, within [`SECURITY_TIMEOUT`] (else its
/// group killed).
fn wait_for(child: &mut std::process::Child, stdin: Option<&[u8]>, kill_group: &dyn Fn()) -> Option<(bool, Vec<u8>)> {
    if let (Some(input), Some(mut pipe)) = (stdin, child.stdin.take()) {
        let _ = pipe.write_all(input);
    }
    let mut stdout = child.stdout.take()?;
    let reader = std::thread::spawn(move || {
        let mut out = Vec::new();
        let _ = stdout.by_ref().take(4096).read_to_end(&mut out);
        out
    });
    let started = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) if !ABANDONED.load(Ordering::SeqCst) => return Some((status.success(), reader.join().unwrap_or_default())),
            Ok(Some(_)) => return None,
            Ok(None) if started.elapsed() < SECURITY_TIMEOUT => std::thread::sleep(Duration::from_millis(2)),
            _ => {
                kill_group();
                let _ = child.wait();
                return None;
            }
        }
    }
}

/// The key in `keychain`: `Ok(None)` when there is no item, `Err` when the Keychain can't be
/// used (or holds something that isn't a key of ours).
fn keychain_read(program: &Path, service: &str, keychain: &Path) -> Result<Option<[u8; 32]>, ()> {
    let (ok, out) = run(program, &["find-generic-password", "-a", KEYCHAIN_ACCOUNT, "-s", service, "-w"], Some(keychain), None).ok_or(())?;
    if !ok {
        // `security` exits 44 for "not found"; any other failure means the Keychain is unusable.
        let (found, _) = run(program, &["find-generic-password", "-a", KEYCHAIN_ACCOUNT, "-s", service], Some(keychain), None).ok_or(())?;
        return if found { Err(()) } else { Ok(None) };
    }
    let mut out = out;
    let key = std::str::from_utf8(&out).ok().map(|t| t.trim_end_matches('\n')).and_then(decode_hex);
    wipe(&mut out);
    key.map(Some).ok_or(())
}

/// Add the key to `keychain` through `security -i`, the command on stdin. The keychain is named, so
/// `security` never falls back to the default keychain's "Keychain Not Found" prompt.
fn keychain_add(program: &Path, service: &str, keychain: &Path, key: &[u8; 32]) -> Result<(), ()> {
    let mut command = format!("add-generic-password -a {KEYCHAIN_ACCOUNT} -s {service} -w {} {}\n", super::format::hex(key), quoted(keychain));
    let added = matches!(run(program, &["-i"], None, Some(command.as_bytes())), Some((true, _)));
    wipe(unsafe { command.as_bytes_mut() });
    if added {
        Ok(())
    } else {
        Err(())
    }
}

fn keychain_delete(program: &Path, service: &str, keychain: &Path) -> bool {
    run(program, &["delete-generic-password", "-a", KEYCHAIN_ACCOUNT, "-s", service], Some(keychain), None).is_some_and(|(ok, _)| ok)
}

/// Overwrite `bytes` (a key, or text that held one) so the copy doesn't linger; volatile, so the
/// compiler keeps the writes.
pub fn wipe(bytes: &mut [u8]) {
    for b in bytes.iter_mut() {
        // SAFETY: a valid, aligned, exclusive reference.
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

fn decode_hex(text: &str) -> Option<[u8; 32]> {
    if text.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, pair) in text.as_bytes().chunks(2).enumerate() {
        out[i] = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
    }
    Some(out)
}

/// The key in the key file, if there is a valid one (as [`file_key`] reads it); never makes one.
fn existing_file_key(path: &Path) -> Option<[u8; 32]> {
    path.symlink_metadata().is_ok_and(|m| m.is_file()).then(|| file_key(path).ok()).flatten()
}

/// Whether the file at `path` holds a key as the store makes them, whatever its name: 32 random bytes. A text
/// of that length is somebody's.
pub fn is_a_key(path: &Path) -> bool {
    let is_text = |b: &[u8]| std::str::from_utf8(b).is_ok_and(|t| t.chars().all(|c| !c.is_control() || c.is_whitespace()) && t.chars().any(|c| !c.is_whitespace()));
    path.symlink_metadata().is_ok_and(|m| m.is_file() && m.len() == 32) && std::fs::read(path).is_ok_and(|b| b.len() == 32 && !is_text(&b))
}

/// The same for a key's temporary file (`<name>.tmp-<process>`), which may have been cut short.
pub fn is_a_keys_temporary(path: &Path) -> bool {
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or_default();
    let of_a_process = name.rsplit_once(".tmp-").is_some_and(|(_, pid)| !pid.is_empty() && pid.bytes().all(|b| b.is_ascii_digit()));
    of_a_process && (is_a_key(path) || path.symlink_metadata().is_ok_and(|m| m.is_file() && m.len() < 32))
}

fn remove_key_file(path: &Path) {
    match std::fs::remove_file(path) {
        Ok(()) => tracing::debug!("the judgment-memory key file is gone: the Keychain holds the key"),
        Err(e) => tracing::debug!("the judgment-memory key file could not be removed ({})", e.kind()),
    }
}

/// The key file: read when it is a regular file of 32 bytes the user owns, readable by no one
/// else; made with `O_EXCL` (mode 0600) when there is none. Anything else is refused.
pub fn file_key(path: &Path) -> Result<[u8; 32], MemoryError> {
    for _ in 0..3 {
        match std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(path) {
            Ok(mut file) => {
                let meta = file.metadata().map_err(|e| MemoryError::Io(e.kind()))?;
                // SAFETY: geteuid has no preconditions.
                let uid = unsafe { libc::geteuid() };
                if !meta.is_file() || meta.len() != 32 || meta.uid() != uid || meta.mode() & 0o077 != 0 {
                    return Err(MemoryError::KeyRefused);
                }
                let mut key = [0u8; 32];
                file.read_exact(&mut key).map_err(|e| MemoryError::Io(e.kind()))?;
                return Ok(key);
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let key = random_key()?;
                let tmp = path.with_extension(format!("tmp-{}", std::process::id()));
                let made = (|| -> std::io::Result<()> {
                    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).custom_flags(libc::O_NOFOLLOW).open(&tmp)?;
                    f.write_all(&key)?;
                    f.sync_all()?;
                    // Linked into place only if there still is none: a racing process's key wins.
                    std::fs::hard_link(&tmp, path)
                })();
                let _ = std::fs::remove_file(&tmp);
                match made {
                    Ok(()) => return Ok(key),
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                    Err(e) => return Err(MemoryError::Io(e.kind())),
                }
            }
            Err(e) if e.raw_os_error() == Some(libc::ELOOP) => return Err(MemoryError::KeyRefused),
            Err(e) => return Err(MemoryError::Io(e.kind())),
        }
    }
    Err(MemoryError::KeyRefused)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn the_key_file_is_made_once_and_refused_unless_it_is_ours_and_private() {
        let dir = tempdir();
        let path = dir.join("key");
        let key = file_key(&path).unwrap();
        assert_eq!(file_key(&path).unwrap(), key);
        let meta = std::fs::metadata(&path).unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(file_key(&path), Err(MemoryError::KeyRefused), "readable by others");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::write(&path, [1u8; 31]).unwrap();
        assert_eq!(file_key(&path), Err(MemoryError::KeyRefused), "not 32 bytes");
        std::fs::remove_file(&path).unwrap();
        std::os::unix::fs::symlink(dir.join("elsewhere"), &path).unwrap();
        assert_eq!(file_key(&path), Err(MemoryError::KeyRefused), "a symlink");
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        assert_eq!(file_key(&path), Err(MemoryError::KeyRefused), "a directory");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `exists` names the key file only when it is a regular file (a symlink is no key file).
    #[test]
    fn a_key_is_known_by_what_is_in_it() {
        let dir = tempdir();
        let of = |name: &str, bytes: &[u8]| {
            let path = dir.join(name);
            std::fs::write(&path, bytes).unwrap();
            (is_a_key(&path), is_a_keys_temporary(&path))
        };
        assert_eq!(of("key", &random_key().unwrap()), (true, false));
        assert_eq!(of("key.tmp-12", &random_key().unwrap()), (true, true));
        assert_eq!(of("key.tmp-12", b""), (false, true), "cut short");
        for text in ["exactly 32 letters of the person", "é, and 32 bytes of it, in all..", "two lines, and 32 bytes in all\n\n"] {
            assert_eq!((text.len(), of("key", text.as_bytes())), (32, (false, false)), "{text}");
        }
        assert_eq!(of("key.tmp-notes.txt", &[7; 32]), (true, false));
        assert_eq!(of("key", &[7; 33]), (false, false));
        assert!(!is_a_key(&dir.join("none")));
        std::os::unix::fs::symlink(dir.join("key.tmp-notes.txt"), dir.join("link")).unwrap();
        assert!(!is_a_key(&dir.join("link")), "whose it is isn't known");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_symlink_is_no_key_file() {
        let dir = tempdir();
        let path = dir.join("key");
        let source = KeySource::File(path.clone());
        assert_eq!(source.exists(), None);
        std::fs::write(dir.join("elsewhere"), [0u8; 32]).unwrap();
        std::os::unix::fs::symlink(dir.join("elsewhere"), &path).unwrap();
        assert_eq!(source.exists(), None, "a symlink");
        std::fs::remove_file(&path).unwrap();
        file_key(&path).unwrap();
        assert_eq!(source.exists(), Some(KeyPlace::File));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A stub `security` in `dir`: every call's arguments in `log`, the `-i` command line in `stdin`,
    /// the item in `item`. `default-keychain -d user` prints `default` as `security` does, or fails
    /// as it does when this user has no default keychain (a scratch HOME).
    fn stub(dir: &Path, default: Option<&Path>) -> (PathBuf, PathBuf, PathBuf) {
        let program = dir.join("security");
        let log = dir.join("log");
        let item = dir.join("item");
        let answer = match default {
            Some(path) => format!("printf '    \"%s\"\\n' '{}'", path.display()),
            None => "echo 'security: SecKeychainCopyDomainDefault user: A default keychain could not be found.' >&2; exit 1".into(),
        };
        std::fs::write(
            &program,
            format!(
                "#!/bin/sh\necho \"$@\" >> '{log}'\nitem='{item}'\ncase \"$1\" in\n\
                 default-keychain) {answer};;\n\
                 -i) read -r line; printf '%s\\n' \"$line\" > '{stdin}'; set -- $line; [ \"$1\" = add-generic-password ] || exit 1; printf %s \"$7\" > \"$item\";;\n\
                 find-generic-password) [ -f \"$item\" ] || exit 44; if [ \"$6\" = -w ]; then cat \"$item\"; echo; fi;;\n\
                 delete-generic-password) [ -f \"$item\" ] || exit 44; rm \"$item\";;\n\
                 *) exit 1;;\nesac\n",
                log = log.display(),
                item = item.display(),
                stdin = dir.join("stdin").display(),
            ),
        )
        .unwrap();
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o700)).unwrap();
        (program, log, item)
    }

    fn calls(log: &Path) -> Vec<String> {
        std::fs::read_to_string(log).map(|t| t.lines().map(str::to_string).collect()).unwrap_or_default()
    }

    /// The incident of 2026-11-17: with no default keychain (a scratch HOME), `security
    /// add-generic-password` makes macOS ask the user ("Keychain Not Found"). quis asks only
    /// `default-keychain`, which never shows UI, and then uses the file without a word.
    #[test]
    fn without_a_default_keychain_no_item_call_is_made_and_the_file_serves() {
        let dir = tempdir();
        let (program, log, item) = stub(&dir, None);
        let source = KeySource::Keychain { program, service: "test.aam-jm".into(), file: dir.join("key") };
        let (key, place) = source.load_or_create().unwrap();
        assert_eq!(place, KeyPlace::File);
        assert_eq!(std::fs::read(dir.join("key")).unwrap(), key);
        assert_eq!(source.exists(), Some(KeyPlace::File));
        assert_eq!(source.delete().unwrap(), vec![KeyPlace::File]);
        assert!(!item.exists());
        let calls = calls(&log);
        assert!(!calls.is_empty() && calls.iter().all(|c| c == "default-keychain -d user"), "{calls:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A default keychain that is missing, a directory, relative or unnameable: the file, and
    /// nothing past the question.
    #[test]
    fn a_default_keychain_quis_cannot_use_means_the_file() {
        let dir = tempdir();
        std::fs::create_dir(dir.join("a dir")).unwrap();
        for (default, why) in [
            (dir.join("Library/Keychains/login.keychain-db"), NoKeychain::NoDefault),
            (dir.join("a dir"), NoKeychain::NotOurs),
            (PathBuf::from("Library/Keychains/login.keychain-db"), NoKeychain::NotOurs),
            (dir.join("tab\there"), NoKeychain::NotOurs),
        ] {
            let _ = std::fs::remove_file(dir.join("log"));
            let _ = std::fs::remove_file(dir.join("key"));
            let (program, log, _) = stub(&dir, Some(&default));
            let source = KeySource::Keychain { program, service: "test.aam-jm".into(), file: dir.join("key") };
            assert_eq!(source.keychain_state(), Some(Err(why)), "{default:?}");
            assert_eq!(source.load_or_create().unwrap().1, KeyPlace::File, "{default:?}");
            assert_eq!(source.exists(), Some(KeyPlace::File));
            assert!(calls(&log).iter().all(|c| c == "default-keychain -d user"), "{default:?}: {:?}", calls(&log));
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A usable default keychain (here a file of ours with a space and a quote in its path) is named
    /// in every item call, so `security` never falls back to the default keychain's prompts.
    #[test]
    fn a_usable_default_keychain_is_named_in_every_item_call() {
        let dir = tempdir();
        std::fs::create_dir(dir.join("Key \"chains\"")).unwrap();
        let keychain = dir.join("Key \"chains\"/login.keychain-db");
        std::fs::write(&keychain, b"kych").unwrap();
        let (program, log, item) = stub(&dir, Some(&keychain));
        let source = KeySource::Keychain { program, service: "test.aam-jm".into(), file: dir.join("key") };
        assert_eq!(source.keychain_state(), Some(Ok(keychain.clone())));
        let (key, place) = source.load_or_create().unwrap();
        assert_eq!(place, KeyPlace::Keychain);
        assert!(item.exists() && !dir.join("key").exists());
        assert_eq!(source.load_or_create().unwrap(), (key, KeyPlace::Keychain), "made once");
        assert_eq!(source.exists(), Some(KeyPlace::Keychain));
        let line = std::fs::read_to_string(dir.join("stdin")).unwrap();
        let escaped = keychain.display().to_string().replace('"', "\\\"");
        assert!(line.starts_with("add-generic-password -a aam-jm/1 -s test.aam-jm -w "), "{line}");
        assert!(line.ends_with(&format!(" \"{escaped}\"\n")), "{line}");
        assert_eq!(source.delete().unwrap(), vec![KeyPlace::Keychain]);
        assert!(!item.exists());
        let calls = calls(&log);
        let named = format!(" {}", keychain.display());
        for call in calls.iter().filter(|c| c.contains("generic-password")) {
            assert!(call.ends_with(&named), "{call}");
        }
        assert!(calls.iter().any(|c| c.starts_with("delete-generic-password")), "{calls:?}");
        assert!(!calls.iter().any(|c| c.contains(&super::super::format::hex(&key))), "the key never in an argument");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Only a status with the unlocked and write bits is usable; anything else would ask for the
    /// keychain's password (kSecUnlockStateStatus = 1, kSecReadPermStatus = 2, kSecWritePermStatus = 4;
    /// Security reports 7 unlocked and 2 locked).
    #[test]
    fn only_an_unlocked_status_is_usable() {
        assert_eq!(classify(7), Ok(()));
        assert_eq!(classify(1 | 4), Ok(()));
        for status in [0, 1, 2, 3, 4, 6] {
            assert_eq!(classify(status), Err(NoKeychain::Locked), "{status}");
        }
    }

    /// A stand-in for the Security framework: what it answers, and what it was asked.
    struct Fake {
        path: Result<PathBuf, NoKeychain>,
        status: Result<u32, NoKeychain>,
        asked: Vec<&'static str>,
    }

    impl Framework for Fake {
        fn default_path(&mut self) -> Result<PathBuf, NoKeychain> {
            self.asked.push("path");
            self.path.clone()
        }
        fn status(&mut self) -> Result<u32, NoKeychain> {
            self.asked.push("status");
            self.status
        }
    }

    /// The framework check asks the path, then checks the file, then asks the status; a locked
    /// keychain is never usable; the status is never asked for a keychain that isn't ours.
    #[test]
    fn the_check_asks_the_path_then_the_file_then_the_lock() {
        let dir = tempdir();
        let ours = dir.join("login.keychain-db");
        std::fs::write(&ours, b"kych").unwrap();
        let fake = |path: Result<PathBuf, NoKeychain>, status| Fake { path, status, asked: Vec::new() };
        let mut unlocked = fake(Ok(ours.clone()), Ok(7));
        assert_eq!(decide(&mut unlocked, check_keychain_file), Ok(ours.clone()));
        assert_eq!(unlocked.asked, ["path", "status"]);
        for status in [2, 0, 3] {
            let mut locked = fake(Ok(ours.clone()), Ok(status));
            assert_eq!(decide(&mut locked, check_keychain_file), Err(NoKeychain::Locked), "{status}");
        }
        let mut unknown = fake(Ok(ours.clone()), Err(NoKeychain::Unknown));
        assert_eq!(decide(&mut unknown, check_keychain_file), Err(NoKeychain::Unknown));
        let mut missing = fake(Ok(dir.join("gone.keychain-db")), Ok(7));
        assert_eq!(decide(&mut missing, check_keychain_file), Err(NoKeychain::NoDefault));
        assert_eq!(missing.asked, ["path"], "no status for a file that isn't there");
        let mut a_dir = fake(Ok(dir.clone()), Ok(7));
        assert_eq!(decide(&mut a_dir, check_keychain_file), Err(NoKeychain::NotOurs));
        assert_eq!(a_dir.asked, ["path"], "no status for a file that isn't ours");
        let mut none = fake(Err(NoKeychain::NoDefault), Ok(7));
        assert_eq!(decide(&mut none, check_keychain_file), Err(NoKeychain::NoDefault));
        assert_eq!(none.asked, ["path"]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A key file made while the keychain was locked (or before it was usable) moves into the
    /// keychain once it is usable and holds no key: the same key, so the fingerprints made with it
    /// stay readable; the file is removed only after the keychain gave the key back.
    #[test]
    fn a_file_key_moves_into_a_usable_keychain() {
        let dir = tempdir();
        let keychain = dir.join("login.keychain-db");
        std::fs::write(&keychain, b"kych").unwrap();
        let (program, _, item) = stub(&dir, Some(&keychain));
        let source = KeySource::Keychain { program: program.clone(), service: "test.aam-jm".into(), file: dir.join("key") };
        let file = file_key(&dir.join("key")).unwrap();
        assert_eq!(source.inventory(), KeyInventory { keychain: Some(Ok(false)), file: true });
        assert_eq!(source.load_or_create().unwrap(), (file, KeyPlace::Keychain), "the file's key, now in the keychain");
        assert_eq!(std::fs::read_to_string(&item).unwrap(), super::super::format::hex(&file));
        assert!(!dir.join("key").exists(), "moved");
        assert_eq!(source.inventory(), KeyInventory { keychain: Some(Ok(true)), file: false });
        // A keychain that refuses the key: the file stays and serves.
        std::fs::remove_file(&item).unwrap();
        let file = file_key(&dir.join("key")).unwrap();
        std::fs::write(&program, format!("#!/bin/sh\n[ \"$1\" = default-keychain ] && printf '    \"%s\"\\n' '{}' && exit 0\n[ \"$1\" = find-generic-password ] && exit 44\nexit 1\n", keychain.display())).unwrap();
        assert_eq!(source.load_or_create().unwrap(), (file, KeyPlace::File));
        assert!(dir.join("key").exists(), "kept until the keychain holds it");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// When the keychain holds the key, a key file left from a locked session is removed.
    #[test]
    fn a_leftover_file_key_is_removed_when_the_keychain_holds_the_key() {
        let dir = tempdir();
        let keychain = dir.join("login.keychain-db");
        std::fs::write(&keychain, b"kych").unwrap();
        let (program, _, _) = stub(&dir, Some(&keychain));
        let source = KeySource::Keychain { program, service: "test.aam-jm".into(), file: dir.join("key") };
        let (key, place) = source.load_or_create().unwrap();
        assert_eq!(place, KeyPlace::Keychain);
        let leftover = file_key(&dir.join("key")).unwrap();
        assert_ne!(leftover, key);
        assert_eq!(source.inventory(), KeyInventory { keychain: Some(Ok(true)), file: true });
        assert_eq!(source.load_or_create().unwrap(), (key, KeyPlace::Keychain), "the keychain's key wins");
        assert!(!dir.join("key").exists(), "the leftover is removed");
        // Not a key file of ours (here a directory): left alone.
        std::fs::create_dir(dir.join("key")).unwrap();
        assert_eq!(source.load_or_create().unwrap(), (key, KeyPlace::Keychain));
        assert!(dir.join("key").is_dir());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A `security` run past its timeout is killed with whatever it started (its own process
    /// group), and the file serves.
    #[test]
    fn a_security_run_past_its_timeout_goes_with_its_children() {
        let dir = tempdir();
        let keychain = dir.join("login.keychain-db");
        std::fs::write(&keychain, b"kych").unwrap();
        let program = dir.join("security");
        std::fs::write(
            &program,
            format!(
                "#!/bin/sh\ncase \"$1\" in\n\
                 default-keychain) printf '    \"%s\"\\n' '{}';;\n\
                 find-generic-password) sleep 30 & echo $! > '{}'; wait;;\n\
                 *) exit 1;;\nesac\n",
                keychain.display(),
                dir.join("sleep.pid").display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o700)).unwrap();
        let source = KeySource::Keychain { program, service: "test.aam-jm".into(), file: dir.join("key") };
        let started = Instant::now();
        assert_eq!(source.load_or_create().unwrap().1, KeyPlace::File);
        // Well before the 30 s it would sleep.
        assert!(started.elapsed() < Duration::from_secs(20), "{:?}", started.elapsed());
        let pid: i32 = std::fs::read_to_string(dir.join("sleep.pid")).unwrap().trim().parse().unwrap();
        // SAFETY: signal 0 only checks that the process exists.
        while unsafe { libc::kill(pid, 0) } == 0 {
            assert!(started.elapsed() < Duration::from_secs(25), "the run's child outlived its timeout");
            std::thread::sleep(Duration::from_millis(10));
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_default_keychain_is_read_as_security_prints_it() {
        assert_eq!(parse_default_keychain(b"    \"/var/jane/Library/Keychains/login.keychain-db\"\n"), Some(PathBuf::from("/var/jane/Library/Keychains/login.keychain-db")));
        assert_eq!(parse_default_keychain(b"\"/a b/c\""), Some(PathBuf::from("/a b/c")));
        assert_eq!(parse_default_keychain(b"/a/b\n"), None, "unquoted");
        assert_eq!(parse_default_keychain(b""), None);
        assert_eq!(parse_default_keychain(b"    \""), None);
        assert_eq!(quoted(Path::new("/a b/\"c\\d")), "\"/a b/\\\"c\\\\d\"");
    }

    fn tempdir() -> PathBuf {
        let dir = std::env::temp_dir().join(format!("aam-jm-key-{}-{:?}", std::process::id(), std::thread::current().id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }
}
