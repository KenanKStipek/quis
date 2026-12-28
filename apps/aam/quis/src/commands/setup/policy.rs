//! Managed policy: settings an organisation deploys, which Claude Code applies
//! over the user's own (<https://code.claude.com/docs/en/managed-settings>).
//! Setup refuses to fight them: when managed settings pin
//! `ANTHROPIC_BASE_URL`, restrict providers (`allowedProviders` admits a
//! custom endpoint only for a value managed settings pin), or send Claude
//! Code to a cloud provider, the user's `env` would be overridden or refused.
//! A managed document that cannot be read is a refusal too: Claude Code
//! itself will not start with one.
//!
//! Read here: `managed-settings.json` and `managed-settings.d/*.json` in the
//! system directory, and on macOS the `com.anthropic.claudecode` managed
//! preferences. Server-managed settings (from the organisation's console)
//! arrive at sign-in and cannot be checked offline.

use std::path::{Path, PathBuf};

use serde_json::Value;

pub use crate::routing::cloud_provider;

/// The managed documents under `root` (`/` outside tests), in Claude Code's
/// merge order, or the first one that cannot be read.
pub(crate) fn documents(root: &Path) -> Result<Vec<(PathBuf, Value)>, String> {
    let mut out = Vec::new();
    let system = if cfg!(target_os = "macos") {
        root.join("Library/Application Support/ClaudeCode")
    } else {
        root.join("etc/claude-code")
    };
    let mut files = Vec::new();
    let main = system.join("managed-settings.json");
    if main.symlink_metadata().is_ok() {
        files.push(main);
    }
    let dropins = system.join("managed-settings.d");
    if dropins.is_dir() {
        let mut names: Vec<PathBuf> = std::fs::read_dir(&dropins)
            .map_err(|e| unreadable(&dropins, e.kind()))?
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
                !name.starts_with('.') && name.ends_with(".json")
            })
            .collect();
        names.sort();
        files.extend(names);
    }
    for file in files {
        let text = std::fs::read_to_string(&file).map_err(|e| unreadable(&file, e.kind()))?;
        match serde_json::from_str::<Value>(&text) {
            Ok(v @ Value::Object(_)) => out.push((file, v)),
            _ => return Err(unreadable(&file, std::io::ErrorKind::InvalidData)),
        }
    }
    if cfg!(target_os = "macos") {
        let prefs = root.join("Library/Managed Preferences");
        let user = std::env::var("USER").unwrap_or_default();
        let mut plists = vec![prefs.join("com.anthropic.claudecode.plist")];
        if !user.is_empty() && !user.contains('/') {
            plists.push(prefs.join(&user).join("com.anthropic.claudecode.plist"));
        }
        for plist in plists.into_iter().filter(|p| p.exists()) {
            let converted = std::process::Command::new("/usr/bin/plutil")
                .args(["-convert", "json", "-o", "-"])
                .arg(&plist)
                .stderr(std::process::Stdio::null())
                .output()
                .map_err(|e| unreadable(&plist, e.kind()))?;
            match serde_json::from_slice::<Value>(&converted.stdout) {
                Ok(v @ Value::Object(_)) if converted.status.success() => out.push((plist, v)),
                _ => return Err(unreadable(&plist, std::io::ErrorKind::InvalidData)),
            }
        }
    }
    Ok(out)
}

fn unreadable(path: &Path, kind: std::io::ErrorKind) -> String {
    format!(
        "the managed settings at {} cannot be read ({kind}); quis will not change Claude Code's routing on a machine \
         whose policy it cannot read",
        path.display()
    )
}

/// `Err`: why setup must not touch Claude Code's routing here.
pub fn check(root: &Path) -> Result<(), String> {
    for (path, doc) in documents(root)? {
        let env = doc.get("env");
        let pinned = |var: &str| env.and_then(|e| e.get(var)).and_then(Value::as_str).map(str::to_string);
        let shown = path.display();
        if pinned("ANTHROPIC_BASE_URL").is_some() {
            return Err(format!(
                "your organisation's managed settings ({shown}) pin ANTHROPIC_BASE_URL, which overrides your own; \
                 quis does not override managed policy. Ask your administrator to route Claude Code through quis."
            ));
        }
        if doc.get("allowedProviders").is_some() {
            return Err(format!(
                "your organisation's managed settings ({shown}) set allowedProviders: Claude Code then admits a custom \
                 endpoint only for a value managed settings pin, so it would refuse quis. quis does not override \
                 managed policy."
            ));
        }
        if let Some(provider) = cloud_provider(pinned) {
            return Err(format!(
                "your organisation's managed settings ({shown}) send Claude Code to {provider}; quis routes only the \
                 Anthropic API, and does not override managed policy."
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cloud_switches() {
        let only = |var: &'static str, v: &'static str| move |k: &str| (k == var).then(|| v.to_string());
        assert_eq!(cloud_provider(only("CLAUDE_CODE_USE_BEDROCK", "1")), Some("Amazon Bedrock"));
        assert_eq!(cloud_provider(only("CLAUDE_CODE_USE_VERTEX", "true")), Some("Google Vertex AI"));
        assert_eq!(cloud_provider(only("CLAUDE_CODE_USE_BEDROCK", "0")), None);
        assert_eq!(cloud_provider(|_| None), None);
    }

    #[test]
    fn no_policy_is_fine() {
        let dir = tempfile::tempdir().unwrap();
        assert!(check(dir.path()).is_ok());
    }
}
