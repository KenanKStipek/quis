//! Credentials and login. The hosted API key lives in
//! `$XDG_CONFIG_HOME/quis/credentials` (default `~/.config/quis/credentials`) with
//! mode 0600 — a file of its own, apart from AAM's `config.yaml` in the same
//! directory. Precedence: flags > env (`QUIS_API_KEY`, `QUIS_POLICY`,
//! `QUIS_API_URL`) > file. A key is never printed, logged or put in argv.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::exit::CliError;

/// The hosted API, used only by `judge --remote` and `--stream`; quis judges locally otherwise.
/// Override with `--api-url`, `QUIS_API_URL` or the credentials file.
pub const DEFAULT_API_URL: &str = "https://api.archangelmichael.app";

pub const ENV_API_KEY: &str = "QUIS_API_KEY";
pub const ENV_POLICY: &str = "QUIS_POLICY";
pub const ENV_API_URL: &str = "QUIS_API_URL";

/// What the credentials file holds. Unknown keys in the file are preserved on save.
#[derive(Default, Clone, PartialEq, Eq)]
pub struct Credentials {
    pub api_key: Option<String>,
    pub api_url: Option<String>,
}

// A derived Debug would print the key into any `{:?}`.
impl std::fmt::Debug for Credentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Credentials")
            .field("api_key", &self.api_key.as_ref().map(|_| "<redacted>"))
            .field("api_url", &self.api_url)
            .finish()
    }
}

/// Values given as flags; they beat the environment and the file.
#[derive(Debug, Default, Clone)]
pub struct Flags {
    pub api_url: Option<String>,
    pub policy: Option<String>,
}

#[derive(Clone)]
pub struct Resolved {
    pub api_key: Option<String>,
    pub api_url: String,
    pub policy: Option<String>,
    /// Set when a key is stored but is not sent: the stored key belongs to this
    /// URL, and the flag or `QUIS_API_URL` points somewhere else.
    pub key_withheld_for: Option<String>,
}

// A derived Debug would print the key into any `{:?}` — keep it out of reach.
impl std::fmt::Debug for Resolved {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Resolved")
            .field("api_key", &self.api_key.as_ref().map(|_| "<redacted>"))
            .field("api_url", &self.api_url)
            .field("policy", &self.policy)
            .field("key_withheld_for", &self.key_withheld_for)
            .finish()
    }
}

pub fn validate_url(url: &str) -> Result<(), CliError> {
    if url.starts_with("http://") || url.starts_with("https://") {
        Ok(())
    } else {
        Err(CliError::Usage(format!(
            "API URL must start with http:// or https:// (got {url:?})"
        )))
    }
}

/// `$XDG_CONFIG_HOME/quis/credentials`, falling back to `~/.config/quis/credentials`.
pub fn credentials_path(env: &dyn Fn(&str) -> Option<String>) -> Result<PathBuf, CliError> {
    let base = match non_empty(env("XDG_CONFIG_HOME")) {
        Some(xdg) => PathBuf::from(xdg),
        None => match non_empty(env("HOME")) {
            Some(home) => PathBuf::from(home).join(".config"),
            None => {
                return Err(CliError::Usage(
                    "cannot find a config directory: set XDG_CONFIG_HOME or HOME".into(),
                ))
            }
        },
    };
    Ok(base.join("quis").join("credentials"))
}

fn non_empty(v: Option<String>) -> Option<String> {
    v.filter(|s| !s.trim().is_empty())
}

pub fn load_file(path: &Path) -> Result<Credentials, CliError> {
    let table = read_table(path)?;
    let get = |k: &str| table.get(k).and_then(|v| v.as_str()).map(str::to_owned);
    Ok(Credentials {
        api_key: get("api_key"),
        api_url: get("api_url"),
    })
}

fn read_table(path: &Path) -> Result<toml::Table, CliError> {
    match fs::read_to_string(path) {
        Ok(text) => text.parse::<toml::Table>().map_err(|_| {
            // The parse error can quote the offending line; never echo file content.
            CliError::Usage(format!(
                "{} isn't valid TOML: mend it, or remove it",
                path.display()
            ))
        }),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(toml::Table::new()),
        Err(e) => Err(CliError::Usage(format!(
            "cannot read {}: {}",
            path.display(),
            e.kind()
        ))),
    }
}

/// Whether two API URLs name the same gate (case and trailing slashes aside).
pub fn same_url(a: &str, b: &str) -> bool {
    a.trim_end_matches('/')
        .eq_ignore_ascii_case(b.trim_end_matches('/'))
}

/// Whether `url` is plain `http://` to a host that is not this machine. Keys and
/// prompts would cross the network in the clear.
pub fn plain_http_warning(url: &str) -> Option<String> {
    let rest = url.get(..7).filter(|p| p.eq_ignore_ascii_case("http://"))?;
    let rest = &url[rest.len()..];
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let host_port = authority.rsplit('@').next().unwrap_or_default();
    let host = match host_port.strip_prefix('[') {
        Some(v6) => v6.split(']').next().unwrap_or_default(),
        None => host_port.split(':').next().unwrap_or_default(),
    };
    let loopback = host.eq_ignore_ascii_case("localhost")
        || host == "::1"
        || host
            .parse::<std::net::Ipv4Addr>()
            .is_ok_and(|ip| ip.is_loopback());
    if loopback {
        return None;
    }
    Some(format!(
        "warning: {url} is plain http:// to another computer: your API key and your texts \
         cross the network where others can read them. Use https://."
    ))
}

/// Flags > env > file > defaults. (The policy has no file entry: it comes from the
/// flag or `QUIS_POLICY`.)
///
/// An explicit `QUIS_API_KEY` goes wherever the URL points. The stored key goes
/// only to the URL stored with it (the default URL if none was stored): pointed
/// anywhere else it is withheld (`key_withheld_for`), so a stray flag or
/// environment variable cannot carry it to another server.
pub fn resolve(
    flags: &Flags,
    env: &dyn Fn(&str) -> Option<String>,
    file: &Credentials,
) -> Resolved {
    let pick = |flag: &Option<String>, env_name: &str, file_value: &Option<String>| {
        non_empty(flag.clone())
            .or_else(|| non_empty(env(env_name)))
            .or_else(|| non_empty(file_value.clone()))
    };
    let api_url = pick(&flags.api_url, ENV_API_URL, &file.api_url)
        .unwrap_or_else(|| DEFAULT_API_URL.to_string());
    let (api_key, key_withheld_for) = match non_empty(env(ENV_API_KEY)) {
        Some(key) => (Some(key), None),
        None => match non_empty(file.api_key.clone()) {
            Some(key) => {
                let home =
                    non_empty(file.api_url.clone()).unwrap_or_else(|| DEFAULT_API_URL.to_string());
                if same_url(&home, &api_url) {
                    (Some(key), None)
                } else {
                    (None, Some(home))
                }
            }
            None => (None, None),
        },
    };
    Resolved {
        api_key,
        api_url,
        policy: resolve_policy(flags, env),
        key_withheld_for,
    }
}

/// The policy for runs that never read the credentials file (local judging).
pub fn resolve_policy(flags: &Flags, env: &dyn Fn(&str) -> Option<String>) -> Option<String> {
    non_empty(flags.policy.clone()).or_else(|| non_empty(env(ENV_POLICY)))
}

/// Load the file at the standard location and resolve against flags and env.
pub fn load(flags: &Flags, env: &dyn Fn(&str) -> Option<String>) -> Result<Resolved, CliError> {
    let path = credentials_path(env)?;
    warn_if_loose(&path);
    let file = load_file(&path)?;
    Ok(resolve(flags, env, &file))
}

#[cfg(unix)]
fn warn_if_loose(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    if let Ok(meta) = fs::metadata(path) {
        if meta.permissions().mode() & 0o077 != 0 {
            eprintln!(
                "warning: {} is readable by other users; run chmod 600 {}",
                path.display(),
                path.display()
            );
        }
    }
}

#[cfg(not(unix))]
fn warn_if_loose(_path: &Path) {}

/// Store the key (and optionally the API URL) with mode 0600, keeping any other
/// settings already in the file. Written to a private temp file and renamed, so
/// the key is never visible with looser permissions.
pub fn save_login(path: &Path, api_key: &str, api_url: Option<&str>) -> Result<(), CliError> {
    let mut table = read_table(path)?;
    table.insert("api_key".into(), toml::Value::String(api_key.to_string()));
    if let Some(url) = api_url {
        table.insert("api_url".into(), toml::Value::String(url.to_string()));
    }
    let text = toml::to_string(&table)
        .map_err(|_| CliError::Usage("could not encode the credentials file".into()))?;

    let dir = path
        .parent()
        .ok_or_else(|| CliError::Usage("credentials path has no parent directory".into()))?;
    create_private_dir(dir)?;
    let tmp = dir.join(format!(".credentials.{}.tmp", std::process::id()));
    let io_err =
        |e: std::io::Error| CliError::Usage(format!("cannot write credentials: {}", e.kind()));
    let result = (|| {
        let mut f = open_private(&tmp)?;
        f.write_all(text.as_bytes())?;
        f.sync_all()?;
        fs::rename(&tmp, path)?;
        // The rename is durable only once the directory entry is.
        sync_dir(dir)
    })();
    if let Err(e) = result {
        let _ = fs::remove_file(&tmp);
        return Err(io_err(e));
    }
    Ok(())
}

#[cfg(unix)]
fn sync_dir(dir: &Path) -> std::io::Result<()> {
    fs::File::open(dir)?.sync_all()
}

#[cfg(not(unix))]
fn sync_dir(_dir: &Path) -> std::io::Result<()> {
    Ok(())
}

#[cfg(unix)]
fn create_private_dir(dir: &Path) -> Result<(), CliError> {
    use std::os::unix::fs::DirBuilderExt;
    use std::os::unix::fs::PermissionsExt;
    let err = |e: std::io::Error| {
        CliError::Usage(format!("cannot create {}: {}", dir.display(), e.kind()))
    };
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .map_err(err)?;
    // `mode` applies only to directories created just now; an existing one (made
    // by an older run, or by hand) is tightened too — it holds the key.
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).map_err(err)
}

#[cfg(not(unix))]
fn create_private_dir(dir: &Path) -> Result<(), CliError> {
    fs::create_dir_all(dir)
        .map_err(|e| CliError::Usage(format!("cannot create {}: {}", dir.display(), e.kind())))
}

#[cfg(unix)]
fn open_private(path: &Path) -> std::io::Result<fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}

#[cfg(not(unix))]
fn open_private(path: &Path) -> std::io::Result<fs::File> {
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn env_of(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let map: HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        move |k| map.get(k).cloned()
    }

    #[test]
    fn precedence_is_flags_then_env_then_file() {
        let file = Credentials {
            api_key: Some("file-key".into()),
            api_url: Some("http://file".into()),
        };
        let env = env_of(&[(ENV_API_URL, "http://env"), (ENV_POLICY, "env-policy")]);
        let flags = Flags {
            api_url: Some("http://flag".into()),
            policy: None,
        };
        let r = resolve(&flags, &env, &file);
        assert_eq!(r.api_url, "http://flag");
        assert_eq!(r.policy.as_deref(), Some("env-policy"));
        // The flag moved the URL off the one the stored key belongs to.
        assert!(r.api_key.is_none());
        assert_eq!(r.key_withheld_for.as_deref(), Some("http://file"));

        let env = env_of(&[(ENV_API_KEY, "env-key")]);
        let r = resolve(&Flags::default(), &env, &file);
        assert_eq!(r.api_key.as_deref(), Some("env-key"));
        assert_eq!(r.api_url, "http://file");
    }

    #[test]
    fn empty_values_are_unset_and_defaults_apply() {
        let env = env_of(&[(ENV_API_URL, ""), (ENV_API_KEY, "  ")]);
        let r = resolve(&Flags::default(), &env, &Credentials::default());
        assert_eq!(r.api_url, DEFAULT_API_URL);
        assert!(r.api_key.is_none());
        assert!(r.policy.is_none());
    }

    #[test]
    fn credentials_path_honours_xdg_then_home() {
        let p = credentials_path(&env_of(&[("XDG_CONFIG_HOME", "/x"), ("HOME", "/h")])).unwrap();
        assert_eq!(p, PathBuf::from("/x/quis/credentials"));
        let p = credentials_path(&env_of(&[("HOME", "/h")])).unwrap();
        assert_eq!(p, PathBuf::from("/h/.config/quis/credentials"));
        assert!(credentials_path(&env_of(&[])).is_err());
    }

    #[test]
    fn url_must_be_http() {
        assert!(validate_url("https://gate.test").is_ok());
        assert!(validate_url("ftp://x").is_err());
        assert!(validate_url("gate.test").is_err());
    }

    #[test]
    fn debug_never_shows_the_key() {
        let r = Resolved {
            api_key: Some("sk-test-CANARY-1".into()),
            api_url: "u".into(),
            policy: None,
            key_withheld_for: None,
        };
        assert!(!format!("{r:?}").contains("CANARY"));
        let c = Credentials {
            api_key: Some("sk-test-CANARY-2".into()),
            api_url: None,
        };
        assert!(!format!("{c:?}").contains("CANARY"));
    }

    #[test]
    fn the_stored_key_goes_only_to_the_url_stored_with_it() {
        let stored = Credentials {
            api_key: Some("sk-test-CANARY-file".into()),
            api_url: Some("https://gate.test".into()),
        };
        let flags = |url: &str| Flags {
            api_url: Some(url.into()),
            policy: None,
        };
        // Same gate (trailing slash and case aside): sent.
        let r = resolve(&flags("https://GATE.test/"), &env_of(&[]), &stored);
        assert_eq!(r.api_key.as_deref(), Some("sk-test-CANARY-file"));
        // Elsewhere, by flag or by QUIS_API_URL: withheld.
        let r = resolve(&flags("https://evil.test"), &env_of(&[]), &stored);
        assert!(r.api_key.is_none());
        assert_eq!(r.key_withheld_for.as_deref(), Some("https://gate.test"));
        let r = resolve(
            &Flags::default(),
            &env_of(&[(ENV_API_URL, "https://evil.test")]),
            &stored,
        );
        assert!(r.api_key.is_none() && r.key_withheld_for.is_some());
        // An explicit QUIS_API_KEY goes where it is pointed.
        let r = resolve(
            &flags("https://evil.test"),
            &env_of(&[(ENV_API_KEY, "sk-test-CANARY-env")]),
            &stored,
        );
        assert_eq!(r.api_key.as_deref(), Some("sk-test-CANARY-env"));
        assert!(r.key_withheld_for.is_none());
        // A key stored without a URL belongs to the default gate.
        let bare = Credentials {
            api_key: Some("sk-test-CANARY-file".into()),
            api_url: None,
        };
        assert!(resolve(&Flags::default(), &env_of(&[]), &bare)
            .api_key
            .is_some());
        assert!(resolve(&flags("http://127.0.0.1:1"), &env_of(&[]), &bare)
            .api_key
            .is_none());
    }

    #[test]
    fn plain_http_warns_except_on_this_machine() {
        for ok in [
            "https://api.example.com",
            "http://localhost:8080",
            "http://127.0.0.1:8790/x",
            "http://127.9.9.9",
            "http://[::1]:80",
            "http://user@localhost",
        ] {
            assert!(plain_http_warning(ok).is_none(), "{ok}");
        }
        for bad in [
            "http://api.example.com",
            "HTTP://10.0.0.5:8080",
            "http://localhost.evil.test",
            "http://127.0.0.1.evil.test",
            "http://localhost@evil.test",
        ] {
            assert!(plain_http_warning(bad).is_some(), "{bad}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn save_login_writes_0600_and_keeps_other_settings() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("quis").join("credentials");
        save_login(&path, "sk-test-CANARY-1", Some("http://gate.test")).unwrap();
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            fs::metadata(path.parent().unwrap())
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );

        let mut table = read_table(&path).unwrap();
        table.insert("note".into(), toml::Value::String("keep me".into()));
        fs::write(&path, toml::to_string(&table).unwrap()).unwrap();

        save_login(&path, "sk-test-CANARY-2", None).unwrap();
        let loaded = load_file(&path).unwrap();
        assert_eq!(loaded.api_key.as_deref(), Some("sk-test-CANARY-2"));
        assert_eq!(loaded.api_url.as_deref(), Some("http://gate.test"));
        let kept = read_table(&path).unwrap();
        assert_eq!(kept.get("note").and_then(|v| v.as_str()), Some("keep me"));
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    #[cfg(unix)]
    #[test]
    fn an_existing_loose_config_dir_is_tightened_to_0700() {
        use std::os::unix::fs::PermissionsExt;
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("quis");
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        save_login(&dir.join("credentials"), "sk-test-CANARY-1", None).unwrap();
        assert_eq!(
            fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        // The temp file is gone and only the credentials remain.
        let names: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names, ["credentials"]);
    }

    #[test]
    fn invalid_toml_is_refused_without_echoing_content() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("credentials");
        fs::write(&path, "api_key = sk-test-CANARY-oops").unwrap();
        let err = load_file(&path).unwrap_err();
        assert!(!err.message().contains("CANARY"));
        assert_eq!(err.code(), crate::exit::USAGE);
    }
}
