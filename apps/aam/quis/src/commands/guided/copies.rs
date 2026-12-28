//! Copies of Claude Code and Codex that no terminal starts: those an editor brings for itself, and what the
//! disk says of a further one. **None is ever started, not even for its version:** one whose signature was
//! revoked makes macOS warn the person and move the file to the Bin. A folder's name and its `package.json`
//! have to do.
//!
//! No list of editors is ever whole, so whoever shows these says which ones quis knows ([`KNOWN`]).

use std::path::{Path, PathBuf};

use serde_json::Value;

use super::files;
use super::look::{is_a_version, Version};

/// The editors that are looked at, for a person.
pub const KNOWN: &str = "An editor can bring its own Claude Code or Codex. quis knows those of Zed, VS Code, Cursor, Windsurf and Antigravity.";

/// The first `codex-acp` that starts a real Codex.
pub const STARTS_CODEX: Version = Version(2, 0, 0);

/// What an editor brings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kind {
    ClaudeCode,
    /// OpenAI's own extension, which reads Codex's settings.
    CodexExtension,
    /// Codex inside another program (`codex-acp`): it goes past quis.
    CodexAcp,
    /// The later `codex-acp`, which starts a real Codex: that one reads Codex's settings.
    CodexByAcp,
}

impl Kind {
    pub fn tool(self) -> &'static str {
        if self == Kind::ClaudeCode { "claude-code" } else { "codex" }
    }

    pub fn tool_name(self) -> &'static str {
        if self == Kind::ClaudeCode { "Claude Code" } else { "Codex" }
    }
}

/// A copy that an editor brings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Brought {
    /// A stable word for the editor, and its name.
    pub editor: (&'static str, &'static str),
    pub kind: Kind,
    /// The program where it is known, else its folder.
    pub path: PathBuf,
    /// Of OpenAI's extension and of `codex-acp` it is their own, not Codex's.
    pub version: Option<String>,
}

impl Brought {
    pub fn number(&self) -> Option<Version> {
        self.version.as_deref().and_then(Version::parse)
    }
}

const ZED: (&str, &str) = ("zed", "Zed");

/// VS Code and those made from it, with the folders in the home folder that hold their extensions.
const LIKE_VS_CODE: [((&str, &str), &[&str]); 6] = [
    (("vscode", "VS Code"), &[".vscode", ".vscode-server"]),
    (("vscode-insiders", "VS Code Insiders"), &[".vscode-insiders", ".vscode-server-insiders"]),
    (("vscodium", "VSCodium"), &[".vscode-oss", ".vscodium-server"]),
    (("cursor", "Cursor"), &[".cursor", ".cursor-server"]),
    (("windsurf", "Windsurf"), &[".windsurf", ".windsurf-next", ".windsurf-server"]),
    (("antigravity", "Antigravity"), &[".antigravity", ".antigravity-server"]),
];

/// The copies that the editors on this computer bring: the newest of each editor and tool, since editors keep
/// the older ones beside it.
pub fn of_editors(home: &Path) -> Vec<Brought> {
    let mut all = Vec::new();
    of_zed(home, &mut all);
    for (editor, folders) in LIKE_VS_CODE {
        folders.iter().for_each(|f| of_extensions(editor, &home.join(f).join("extensions"), &mut all));
    }
    let mut newest: Vec<Brought> = Vec::new();
    for copy in all {
        match newest.iter_mut().find(|c| c.editor == copy.editor && c.kind.tool() == copy.kind.tool()) {
            Some(there) if copy.number() > there.number() => *there = copy,
            Some(_) => {}
            None => newest.push(copy),
        }
    }
    newest.sort_by_key(|c| (c.editor != ZED, c.kind));
    newest
}

fn entries(dir: &Path) -> Vec<PathBuf> {
    let mut all: Vec<PathBuf> = std::fs::read_dir(dir).map(|d| d.flatten().map(|e| e.path()).collect()).unwrap_or_default();
    all.sort();
    all
}

fn name_of(path: &Path) -> &str {
    path.file_name().and_then(|n| n.to_str()).unwrap_or_default()
}

/// A word of a `package.json` that is a version.
fn said_in(folder: &Path, key: &str) -> Option<String> {
    let v: Value = serde_json::from_slice(&files::read(&folder.join("package.json")).ok()??).ok()?;
    v[key].as_str().filter(|v| is_a_version(v)).map(str::to_string)
}

/// Zed's folder for agents: one per agent and version, and under `registry` those of its list of agents.
fn of_zed(home: &Path, all: &mut Vec<Brought>) {
    let data = std::env::var_os("XDG_DATA_HOME").filter(|x| !x.is_empty()).map_or_else(|| home.join(".local/share"), PathBuf::from);
    let places = if cfg!(target_os = "macos") { vec![home.join("Library/Application Support/Zed")] } else { vec![data.join("zed"), home.join(".var/app/dev.zed.Zed/data/zed")] };
    for agents in places.iter().map(|p| p.join("external_agents")) {
        let registry = agents.join("registry");
        let npx = entries(&registry.join("npx"));
        let versions = [&agents, &registry].into_iter().flat_map(|d| entries(d)).filter(|d| *d != registry && name_of(d) != "npx").flat_map(|agent| entries(&agent));
        for install in versions.chain(npx) {
            all.extend(a_claude(&install).into_iter().chain(a_codex_acp(&install)).map(|(kind, path, version)| Brought { editor: ZED, kind, path, version }));
        }
    }
}

/// The Claude Code in the Claude Agent SDK: the SDK names its version, which isn't its own.
fn a_claude(install: &Path) -> Option<(Kind, PathBuf, Option<String>)> {
    let theirs = install.join("node_modules/@anthropic-ai");
    let sdk = theirs.join("claude-agent-sdk");
    if !sdk.is_dir() {
        return None;
    }
    // One program for each system, in a package beside it; an older SDK has a script.
    let native = entries(&theirs).into_iter().filter(|d| name_of(d).starts_with("claude-agent-sdk-")).map(|d| d.join("claude"));
    let program = native.chain([sdk.join("cli.js")]).find(|p| p.is_file()).unwrap_or_else(|| sdk.clone());
    Some((Kind::ClaudeCode, program, said_in(&sdk, "claudeCodeVersion")))
}

fn a_codex_acp(install: &Path) -> Option<(Kind, PathBuf, Option<String>)> {
    let program = install.join("codex-acp");
    if program.is_file() {
        return Some((Kind::CodexAcp, program, Some(name_of(install).trim_start_matches('v').to_string()).filter(|v| is_a_version(v))));
    }
    let package = entries(&install.join("node_modules")).into_iter().map(|scope| scope.join("codex-acp")).find(|p| p.is_dir())?;
    let version = said_in(&package, "version");
    let starts_codex = version.as_deref().and_then(Version::parse).is_some_and(|v| v >= STARTS_CODEX);
    Some((if starts_codex { Kind::CodexByAcp } else { Kind::CodexAcp }, package, version))
}

/// `anthropic.claude-code-2.1.274-darwin-arm64`: publisher, name, version, system.
fn of_extensions(editor: (&'static str, &'static str), dir: &Path, all: &mut Vec<Brought>) {
    // Those the editor has taken out, and deletes when it starts again.
    let gone: Value = files::read(&dir.join(".obsolete")).ok().flatten().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
    for folder in entries(dir).into_iter().filter(|d| d.is_dir() && gone[name_of(d)] != true) {
        for (prefix, kind) in [("anthropic.claude-code-", Kind::ClaudeCode), ("openai.chatgpt-", Kind::CodexExtension)] {
            let Some(rest) = name_of(&folder).strip_prefix(prefix) else { continue };
            let version = rest.split('-').next().filter(|v| is_a_version(v)).map(str::to_string).or_else(|| said_in(&folder, "version"));
            let program = match kind {
                Kind::ClaudeCode => vec![folder.join("resources/native-binary/claude")],
                _ => entries(&folder.join("bin")).into_iter().map(|d| d.join("codex")).collect(),
            };
            let path = program.into_iter().find(|p| p.is_file()).unwrap_or_else(|| folder.clone());
            all.push(Brought { editor, kind, path, version });
        }
    }
}

/// What the disk says of a program's version, by how it was installed: npm's `package.json`, a folder of
/// Homebrew's, `…/versions/<v>`. `None`: nothing says it, or what lies there isn't the tool itself.
pub fn version_on_disk(program: &Path) -> Option<String> {
    let real = program.canonicalize().ok()?;
    let text = real.to_str()?;
    let version = |v: &str| Some(v.to_string()).filter(|v| is_a_version(v));
    if let Some((before, rest)) = text.rsplit_once("/node_modules/") {
        let package: PathBuf = Path::new(rest).components().take(2).collect();
        // Both keep the program for each system in a package beside their own.
        let ours = |p: &str| package.to_str().and_then(|n| n.strip_prefix(p)).is_some_and(|r| r.is_empty() || r.starts_with("-darwin-") || r.starts_with("-linux-"));
        let ours = ours("@anthropic-ai/claude-code") || ours("@openai/codex");
        return ours.then(|| said_in(&Path::new(before).join("node_modules").join(package), "version")).flatten();
    }
    for homebrews in ["/Caskroom/", "/Cellar/"] {
        if let Some((_, rest)) = text.split_once(homebrews) {
            let mut parts = rest.split('/');
            let ours = parts.next().is_some_and(|n| ["claude-code", "codex"].contains(&n.split('@').next().unwrap_or_default()));
            return parts.next().filter(|_| ours).and_then(version);
        }
    }
    text.rsplit_once("/versions/").and_then(|(_, rest)| version(rest.split('/').next()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn put(path: &Path, text: &str) {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }

    #[test]
    fn what_the_disk_says_of_a_version() {
        let t = tempfile::tempdir().unwrap();
        let of = |lies: &str, package: &str| {
            let file = t.path().join(lies);
            put(&file, "x");
            if let Some((before, rest)) = lies.rsplit_once("/node_modules/") {
                let folder: Vec<&str> = rest.split('/').take(2).collect();
                put(&t.path().join(before).join("node_modules").join(folder.join("/")).join("package.json"), package);
            }
            version_on_disk(&file)
        };
        assert_eq!(of("a/lib/node_modules/@anthropic-ai/claude-code/cli.js", r#"{"version": "2.1.81"}"#).as_deref(), Some("2.1.81"));
        assert_eq!(of("a/lib/node_modules/@openai/codex/bin/codex", r#"{"version": "0.1.2504172351"}"#).as_deref(), Some("0.1.2504172351"));
        assert_eq!(of("a/lib/node_modules/@openai/codex/node_modules/@openai/codex-darwin-arm64/vendor/codex", r#"{"version": "0.148.0-darwin-arm64"}"#).as_deref(), Some("0.148.0-darwin-arm64"));
        assert_eq!(of("b/Caskroom/claude-code/2.1.99/claude", "").as_deref(), Some("2.1.99"));
        assert_eq!(of("b/Cellar/codex/0.148.0/bin/codex", "").as_deref(), Some("0.148.0"));
        assert_eq!(of("c/share/claude/versions/2.1.356", "").as_deref(), Some("2.1.356"));
        // Another program's version says nothing of this one, and Node's isn't a tool's.
        assert_eq!(of("d/node_modules/@me/wrapper/claude", r#"{"version": "9.9.9"}"#), None);
        assert_eq!(of("d/node_modules/@openai/codex-helper/codex", r#"{"version": "9.9.9"}"#), None);
        for unknown in ["bin/claude", ".nvm/versions/node/v24.1.0/bin/claude", "b/Cellar/wrapper/9.9.9/bin/claude"] {
            assert_eq!(of(unknown, ""), None, "{unknown}");
        }
        assert_eq!(of("e/node_modules/@openai/codex/x", "{broken"), None);
    }

    /// npm's older `codex-acp` holds a Codex of its own, which reads no settings; the later one starts a real one.
    #[test]
    fn an_older_codex_acp_of_npms_goes_past_quis_and_a_later_one_does_not() {
        for (version, kind) in [("0.9.4", Kind::CodexAcp), ("1.9.9", Kind::CodexAcp), ("2.0.0", Kind::CodexByAcp), ("2.14.1", Kind::CodexByAcp), ("x", Kind::CodexAcp)] {
            let t = tempfile::tempdir().unwrap();
            put(&t.path().join("node_modules/@zed-industries/codex-acp/package.json"), &format!(r#"{{"version": "{version}"}}"#));
            assert_eq!(a_codex_acp(t.path()).unwrap().0, kind, "{version}");
        }
    }

    #[test]
    fn an_extension_that_the_editor_took_out_does_not_count() {
        let t = tempfile::tempdir().unwrap();
        let dir = t.path().join(".cursor/extensions");
        for d in ["openai.chatgpt-26.513.21555-darwin-arm64", "openai.chatgpt-26.9.1-darwin-arm64", "anthropic.claude-code-2.1.300", "anthropic.claude-codex-9.9.9", "openai.chatgpt"] {
            std::fs::create_dir_all(dir.join(d)).unwrap();
        }
        let of = || of_editors(t.path()).into_iter().map(|c| (c.editor.0, c.kind, c.version.unwrap_or_default())).collect::<Vec<_>>();
        assert_eq!(of(), [("cursor", Kind::ClaudeCode, "2.1.300".into()), ("cursor", Kind::CodexExtension, "26.513.21555".into())], "26.513 is later than 26.9");
        put(&dir.join(".obsolete"), r#"{"openai.chatgpt-26.513.21555-darwin-arm64": true, "anthropic.claude-code-2.1.300": true}"#);
        assert_eq!(of(), [("cursor", Kind::CodexExtension, "26.9.1".into())]);
    }
}
