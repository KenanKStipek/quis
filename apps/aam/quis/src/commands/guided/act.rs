//! What setup does to a tool, and how it is taken out again.
//!
//! Each item is written into the record before anything changes, with its files as they are, and again when
//! it is done. Taking it out first asks the tool's own command to do it, then puts each file back to the
//! byte where nothing of the person's was changed since, and removes the folders that weren't there.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use serde_json::Value;

use super::super::setup::{claude_plugin, service};
use super::app;
use super::check::{self, Outcome, Part};
use super::files::{self, Kept, Put};
use super::look::{self, Login, Machine};
use super::pieces::{self, Build};
use super::record::{now, Book, How, Item, Record, Tested};
use super::{made, run, system, Ctx};

/// How long one of quis's own setup commands, or a tool's, may take.
const WAIT: Duration = Duration::from_secs(180);
/// The code of a test that has begun, for as long as it hasn't ended.
pub const CUT_OFF: &str = "cut_off";
/// The end of a line setup writes into a shell's file.
const MARK: &str = "# added by quis setup";

/// The settings the old setup command for the plugin keeps, for the one login it was first run for.
fn plugin_backup(ctx: &Ctx) -> PathBuf {
    ctx.config.join("claude-code-plugin-settings.json")
}

/// The build the pieces in use come from.
pub fn current_build(ctx: &Ctx) -> Option<Build> {
    Build::read(&ctx.data.join("current")).ok().or_else(|| ctx.lasting(&ctx.exe).then(|| pieces::beside(&ctx.exe)).flatten())
}

/// The build this running quis belongs to: the one it lies in, the current one when it is the quis in
/// place, else itself alone.
pub fn own_build(ctx: &Ctx) -> Result<Build, String> {
    if let Some(b) = pieces::beside(&ctx.exe) {
        return Ok(b);
    }
    let alone = Build::alone(&ctx.exe, env!("CARGO_PKG_VERSION"))?;
    Ok(current_build(ctx).filter(|b| b.quis() == alone.quis()).unwrap_or(alone))
}

/// Test a tool and write down what it showed, at once. It counts for what was there before the test and after it alike:
/// where that isn't the same, nobody knows which of the two was tested.
///
/// **An earlier "protected" goes as the test begins:** whoever kills quis while it runs, nobody can say any more what it
/// saw. It comes back where the test ends without having shown anything.
pub fn test(ctx: &Ctx, book: &Book, m: &Machine, record: &mut Record, id: &str) -> (Outcome, Vec<Part>) {
    record.shells = ctx.other_shells();
    // `m` may be older than the tests that ran since: what is read now is what is tested.
    let with = look::tested_with(ctx, m, id);
    let earlier = record.tests.get(id).cloned();
    let known = earlier.as_ref().is_some_and(|t| t.with == with && check::is_known_to_go_out(&t.code));
    let back = |record: &mut Record| match &earlier {
        Some(t) => drop(record.tests.insert(id.into(), t.clone())),
        None => drop(record.tests.remove(id)),
    };
    if !known {
        record.tests.insert(id.into(), Tested { protected: false, code: CUT_OFF.into(), at: now(), with: with.clone(), asked_for: None });
        if let Err(why) = book.write(record) {
            back(record);
            return (Outcome::CantTest(format!("what a test shows couldn't be written down, so nothing was asked: {why}")), Vec::new());
        }
    }
    let mut now_there = Machine::look(ctx, record);
    if now_there.is_slow(id) {
        now_there = Machine::look_once_more(ctx, record);
    }
    let (outcome, parts) = check::test(ctx, &now_there, id);
    let after = Machine::look(ctx, record);
    let with_after = look::tested_with(ctx, &after, id);
    let outcome = if with_after == with { outcome } else { outcome.worse(Outcome::CantTest("something of it changed while it was tested: a setting, or a program. Test it again".into())) };
    match &outcome {
        // What was seen counts for what is there now, whatever changed meanwhile.
        o if o.saw_the_key() => drop(record.tests.insert(id.into(), Tested { protected: false, code: o.code().into(), at: now(), with: with_after, asked_for: None })),
        // It says nothing about the tool: what an earlier test showed stands, for what was there then.
        Outcome::CantTest(_) => back(record),
        // Nor does one that came to nothing at a proxy that was too slow, or after one that showed more.
        Outcome::DidNotAsk(..) if known || after.is_slow(id) => back(record),
        o => {
            let asked_for = if let Outcome::DidNotAsk(_, to) = o { to.clone() } else { None };
            record.tests.insert(id.into(), Tested { protected: o.protected(), code: o.code().into(), at: now(), with, asked_for });
        }
    }
    if let Err(why) = book.write(record) {
        tracing::debug!(why, "the test isn't written down");
    }
    (outcome, parts)
}

/// One of quis's setup commands, run as a person would, by the quis at `program`. `Err`: what it said.
pub fn quis_setup(program: &Path, args: &[&str], on: On) -> Result<(), String> {
    let mut c = Command::new(program);
    c.arg("setup").args(args);
    super::without_agents(&mut c);
    match on {
        On::Login(l) if l.default => drop(c.env_remove("CLAUDE_CONFIG_DIR")),
        On::Login(l) => drop(c.env("CLAUDE_CONFIG_DIR", &l.dir)),
        On::Codex(dir) => drop(c.env("CODEX_HOME", dir)),
    }
    let ran = run::run(c, WAIT).map_err(|e| format!("{} can't be started ({})", program.display(), e.kind()))?;
    if ran.ok() {
        return Ok(());
    }
    // Its reason comes first, then what to do next: the reason is what a person needs.
    let reason = ran.err.lines().map(str::trim).find(|l| !l.is_empty()).map(|l| {
        let l = l.strip_prefix("quis: ").unwrap_or(l);
        l.split_once(": ").filter(|(head, _)| head.starts_with("quis setup")).map_or(l, |(_, rest)| rest.strip_prefix("refusing: ").unwrap_or(rest))
    });
    Err(reason.map_or_else(|| ran.said(), str::to_string))
}

/// The port for Codex's proxy: its own, or the next that is free.
pub fn codex_port() -> String {
    let first = super::super::setup::codex::DEFAULT_PORT;
    // Tests run side by side, and beside a real quis: each looks from a port of its own.
    #[cfg(debug_assertions)]
    let first = std::env::var("QUIS_TEST_PORT").ok().and_then(|p| p.parse().ok()).unwrap_or(first);
    system::free_port(first).unwrap_or(first).to_string()
}

/// The settings folder that one of quis's setup commands works on: it may stand in the person's shell alone.
#[derive(Clone, Copy)]
pub enum On<'a> {
    Login(&'a Login),
    Codex(&'a Path),
}

/// Claude Code's files that its plugin commands write, in a login's folder.
const LOGIN_FILES: [&str; 3] = ["settings.json", "plugins/installed_plugins.json", "plugins/known_marketplaces.json"];

/// The files an item changes, and the folders it may make: nothing else is ever written for it, kept for
/// it, or put back.
fn places(ctx: &Ctx, id: &str, folder: &Path) -> (Vec<PathBuf>, Vec<PathBuf>) {
    let shared = [ctx.config.clone(), ctx.data.clone()];
    if id.starts_with("claude-code") {
        let files = LOGIN_FILES.map(|f| folder.join(f)).into_iter().chain([plugin_backup(ctx), look::state_file(ctx, folder)]).collect();
        let dirs = ["cache", "data", "marketplaces"].map(|d| folder.join("plugins").join(d)).into_iter().chain(shared).collect();
        (files, dirs)
    } else if id == "codex" {
        let service = system::service_file(&service::CODEX, &ctx.home);
        let mut dirs = vec![ctx.config.clone(), service.parent().unwrap_or(&service).to_path_buf()];
        dirs.extend(cfg!(target_os = "macos").then(|| ctx.home.join("Library/Logs/quis")));
        (vec![folder.join("config.toml")], dirs)
    } else if id == "pi" {
        (vec![folder.join("settings.json")], vec![folder.to_path_buf()])
    } else if id == "path" {
        // Also those of a zsh that has its files elsewhere now, or that said so when the line was written.
        let zsh = [None, std::env::var_os("ZDOTDIR").map(PathBuf::from), ctx.ways().iter().find_map(|w| w.var("ZDOTDIR")).map(PathBuf::from)];
        let zsh = zsh.iter().filter(|z| z.as_ref().is_none_or(|z| z.is_absolute())).flat_map(|z| system::shell_files(&ctx.home, "zsh", z.as_deref()));
        (zsh.chain(["bash", "sh"].iter().flat_map(|s| system::shell_files(&ctx.home, s, None))).collect(), Vec::new())
    } else if id == app::APP {
        // Its files are a build's, taken out by the build's list.
        (Vec::new(), app::place(ctx).and_then(|to| to.parent().map(Path::to_path_buf)).into_iter().collect())
    } else {
        (Vec::new(), Vec::new())
    }
}

/// An item as it may be: a record that somebody changed can't make quis touch another path. What it named
/// beyond that is given back, to be told.
fn honest(ctx: &Ctx, id: &str, item: &Item) -> (Item, Vec<PathBuf>) {
    let (files, dirs) = places(ctx, id, &item.folder);
    let mut item = item.clone();
    let mut strange: Vec<PathBuf> = item.files.iter().map(|f| f.path.clone()).filter(|p| !files.contains(p)).collect();
    item.files.retain(|f| files.contains(&f.path));
    for f in &mut item.files {
        // Only the shell's file holds what quis wrote itself, and one it made holds its line and no more.
        let its_line = [path_line(), earlier_path_line()].iter().any(|line| f.after.as_deref() == Some(files::sha256(line.as_bytes()).as_str()));
        f.after = f.after.take().filter(|_| id == "path" && (f.before.is_some() || its_line));
    }
    let made = |d: &PathBuf| dirs.iter().chain(&files).any(|p| p.starts_with(d));
    strange.extend(item.dirs.iter().filter(|d| !made(d)).cloned());
    item.dirs.retain(made);
    (item, strange)
}

/// What a quis that was killed as it wrote a file left beside it: `.<name>.quis-<pid>`, the quis gone.
pub fn leftovers(ctx: &Ctx, m: &Machine, record: &Record) -> Vec<PathBuf> {
    let book = ctx.book();
    let mut written: Vec<PathBuf> = vec![ctx.home.join(".local/bin/quis"), book.dir().join("record.json"), system::service_file(&service::CODEX, &ctx.home)];
    written.extend(["codex-setup.json", "claude-code-plugin-settings.json"].map(|f| ctx.config.join(f)));
    written.extend(places(ctx, "path", &ctx.home).0);
    let tools = m.logins.iter().map(|l| (l.id.clone(), l.dir.clone())).chain(m.codex.iter().map(|c| ("codex".into(), c.dir.clone()))).chain(m.pi.iter().map(|p| ("pi".into(), p.dir.clone())));
    for (id, folder) in tools.chain(record.items.iter().map(|(id, i)| (id.clone(), i.folder.clone()))) {
        written.extend(places(ctx, &id, &folder).0);
    }
    let mut all: Vec<PathBuf> = Vec::new();
    for path in written {
        let (Some(dir), prefix) = (path.parent(), format!(".{}.quis-", file_name(&path))) else { continue };
        let old = std::fs::read_dir(dir).into_iter().flatten().flatten().filter(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            name.strip_prefix(&prefix).is_some_and(|pid| !pid.is_empty() && pid.bytes().all(|b| b.is_ascii_digit()) && !super::runs_still(pid)) && e.file_type().is_ok_and(|t| t.is_file())
        });
        all.extend(old.map(|e| e.path()));
    }
    all.sort();
    all.dedup();
    all
}

/// Whether what a login's file holds now is what it held before, and quis's or nobody's entries.
fn login_leftover(name: &str, now: &[u8], before: Option<&[u8]>) -> bool {
    // What the person had set for quis's plugin before it was there comes back with the rest.
    let had = before.and_then(|b| serde_json::from_slice::<Value>(b).ok());
    let before = before.and_then(|b| without_quis(name, b, had.as_ref()));
    without_quis(name, now, had.as_ref()).is_some_and(|now| before.map_or_else(|| is_empty(name, &now), |b| b == now))
}

fn file_name(path: &Path) -> String {
    path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default()
}

/// The files that taking an item out deletes, those that are there now. The files a tool shares with others
/// of quis's are in [`shared_deletes`].
pub fn deletes(ctx: &Ctx, m: &Machine, record: &Record, id: &str) -> Vec<PathBuf> {
    let found = record.items.get(id).map(|i| honest(ctx, id, i).0);
    let folder = found.as_ref().map(|i| i.folder.clone()).or_else(|| m.logins.iter().find(|l| l.id == id).map(|l| l.dir.clone()));
    let mut all = Vec::new();
    // Files that weren't there, and hold nothing of anybody else's.
    for f in found.iter().flat_map(|i| &i.files).filter(|f| f.before.is_none() && f.path != plugin_backup(ctx) && file_name(&f.path) != ".claude.json") {
        let Some(now) = files::read(&f.path).ok().flatten() else { continue };
        let ours = f.after.as_deref() == Some(files::sha256(&now).as_str());
        let goes = match id {
            "path" => ours,
            "codex" => false,
            "pi" => pi_leftover(ctx, folder.as_deref().unwrap_or(Path::new("/")), &now, None),
            _ => login_leftover(&file_name(&f.path), &now, None),
        };
        all.extend(goes.then(|| f.path.clone()));
    }
    if id.starts_with("claude-code") {
        all.extend(folder.iter().flat_map(|f| made::plugin_copies(f)).flat_map(|t| t.files));
        if m.logins.iter().any(|l| l.id == id && l.route.is_some()) {
            all.extend(super::super::setup::undo_deletes());
            all.extend(remembered(crate::memory::CLAUDE_CODE));
        }
    } else if id == app::APP {
        all.extend(app::deletes(ctx));
    } else if id == "codex" {
        all.extend(super::super::setup::codex::undo_deletes());
        all.extend(remembered(crate::memory::CODEX));
    }
    all
}

/// What quis remembers for one tool: the older commands forget it as they take the tool out.
fn remembered(integration: &str) -> Vec<PathBuf> {
    super::uninstall::memory_dir().map(|d| made::memory(&d, Some(integration)).files).unwrap_or_default()
}

/// What goes with the last tool: the plugin's folder, the builds, the record, and quis where setup put it.
pub fn shared_deletes(ctx: &Ctx, m: &Machine, record: &Record) -> Vec<PathBuf> {
    let mut all = if plugin_used_elsewhere(ctx, m).is_empty() { made::plugin_folder(&ctx.data).files } else { Vec::new() };
    all.extend(leftovers(ctx, m, record));
    all.extend([plugin_backup(ctx)].into_iter().filter(|p| p.is_file()));
    if theirs_to_keep(m).is_none() {
        all.extend(made::builds(&ctx.data.join("builds")).into_iter().flat_map(|t| t.files));
        all.extend([ctx.data.join("current")].into_iter().filter(|p| p.symlink_metadata().is_ok()));
    }
    all.extend(made::records(ctx.book().dir()).files);
    let quis = record.quis.as_ref().filter(|k| k.before.is_none() && ctx.may_be_quis(&k.path));
    all.extend(quis.filter(|k| files::read(&k.path).ok().flatten().is_some_and(|b| Some(files::sha256(&b)) == k.after)).map(|k| k.path.clone()));
    all
}

/// Folders that are no login quis knows, and whose Claude Code would still load the plugin.
fn plugin_used_elsewhere(ctx: &Ctx, m: &Machine) -> Vec<PathBuf> {
    let all = claude_plugin::used_by(&ctx.home, &ctx.data.join("claude-code-plugin"), Path::new(""));
    all.into_iter().filter(|dir| !m.logins.iter().any(|l| l.dir == *dir)).collect()
}

/// Whether what lay where setup put quis was another program of that name.
pub fn was_theirs(book: &Book, quis: &Kept) -> bool {
    let before = quis.before.as_ref().and_then(|was| book.store().content(&was.sha256).ok());
    before.is_some_and(|program| !look::is_quis(&program))
}

/// The shell file whose `pi` loads the extension from quis's folder: it has to stay, or their pi wouldn't
/// start.
fn theirs_to_keep(m: &Machine) -> Option<PathBuf> {
    m.pi.as_ref().and_then(|p| p.extension.as_ref()).filter(|e| e.ours).and_then(|e| e.shell_file.clone())
}

fn pi_leftover(ctx: &Ctx, folder: &Path, now: &[u8], before: Option<&[u8]>) -> bool {
    let ours = ctx.data.join("current").join(pieces::AAM_PI);
    let before = before.and_then(|b| serde_json::from_slice::<Value>(b).ok()).unwrap_or(Value::Object(Default::default()));
    without_package(now, folder, &ours).is_some_and(|now| now == before || now == with_no_packages(&before))
}

/// What it takes to change one tool.
pub struct Acts<'a> {
    pub ctx: &'a Ctx,
    pub book: Book,
    pub record: Record,
}

impl Acts<'_> {
    pub fn save(&self) -> Result<(), String> {
        self.book.write(&self.record)
    }

    /// The quis that the pieces use.
    pub fn quis(&self, m: &Machine) -> Result<PathBuf, String> {
        m.quis.installed.as_ref().map(|(p, _)| p.clone()).ok_or_else(|| "quis isn't in place".into())
    }

    // ---- quis itself --------------------------------------------------------------------------------

    /// Put this quis where it may stay, with the pieces it came with.
    pub fn place_quis(&mut self) -> Result<PathBuf, String> {
        let to = self.ctx.home.join(".local/bin/quis");
        let build = self.bring_build(&own_build(self.ctx)?)?;
        let mut kept = self.book.store().keep(&to)?;
        self.record.dirs.extend(files::missing_dirs(to.parent()));
        let bytes = files::read(&build.dir.join(pieces::QUIS))?.ok_or("the build has no quis")?;
        kept.after = Some(files::sha256(&bytes));
        self.record.quis = Some(kept);
        self.save()?;
        let dir = to.parent().unwrap_or(&to);
        std::fs::create_dir_all(dir).map_err(|e| format!("can't make {} ({})", dir.display(), e.kind()))?;
        files::write(&to, &bytes, 0o755)?;
        Ok(to)
    }

    /// Take quis itself out, with its builds, its record and every folder it made, once no tool uses it.
    /// What it says is where that left the program, and the command that removes a quis that stays: never another
    /// program of the person's. `Err`: it is still there, and so is the record.
    pub fn take_out_quis(&self, m: &Machine, also: &[PathBuf]) -> Result<(String, Option<String>), String> {
        let remove = |p: &Path| files::read(p).ok().flatten().filter(|b| look::is_quis(b)).map(|_| format!("rm {}", quoted(&p.display().to_string())));
        let theirs = self.record.quis.as_ref().is_some_and(|k| was_theirs(&self.book, k));
        let (said, command) = match &self.record.quis {
            None => match &m.quis.installed {
                None => ("nothing of it was in place.".to_string(), None),
                Some((p, _)) if m.quis.not_ours => (format!("{} stays: it is your own program named quis.", self.ctx.show(p)), None),
                Some((p, _)) => (format!("{} stays: setup didn't put it there.", self.ctx.show(p)), remove(p)),
            },
            Some(k) if !self.ctx.may_be_quis(&k.path) => (format!("quis's record names {}, where setup never puts quis: left alone.", self.ctx.show(&k.path)), None),
            Some(k) => match (self.book.store().put_back(k, &|_, _| false)?, &k.before) {
                (Put::Left, _) => (format!("{} stays: it was changed since setup put it there.", self.ctx.show(&k.path)), None),
                (_, None) => (format!("{} is gone.", self.ctx.show(&k.path)), None),
                (_, Some(_)) if theirs => (format!("your own program named quis is back at {}.", self.ctx.show(&k.path)), None),
                (_, Some(_)) => (format!("the one from before setup is back at {}.", self.ctx.show(&k.path)), remove(&k.path)),
            },
        };
        if plugin_used_elsewhere(self.ctx, m).is_empty() {
            made::plugin_folder(&self.ctx.data).remove()?;
        }
        // A person's own pi may load the extension from here: without it their pi wouldn't start.
        let said = match theirs_to_keep(m) {
            Some(file) => format!("{said} Your own pi in {} loads quis's extension from {}, so that stays. Take it out there, then remove the folder.", self.ctx.show(&file), self.ctx.show(&self.ctx.data)),
            None => {
                let builds = self.ctx.data.join("builds");
                made::builds(&builds).iter().try_for_each(|b| b.remove().map(drop))?;
                let _ = std::fs::remove_dir(builds);
                let _ = std::fs::remove_file(self.ctx.data.join("current"));
                said
            }
        };
        self.book.remove()?;
        // Only the way to quis's own places, whatever the record says, and only what is empty.
        let own = [self.ctx.data.clone(), self.ctx.config.clone(), self.ctx.home.join(".local/bin")].into_iter().chain(super::uninstall::memory_dir()).collect::<Vec<_>>();
        let made: Vec<PathBuf> = self.record.dirs.iter().filter(|d| own.iter().any(|o| o.starts_with(d))).cloned().collect();
        files::remove_empty(&[made.as_slice(), std::slice::from_ref(&self.ctx.data), also].concat());
        let left = self.ctx.data.symlink_metadata().is_ok() && theirs_to_keep(m).is_none();
        Ok((if left { format!("{said} {} holds something that isn't quis's, so it stays.", self.ctx.show(&self.ctx.data)) } else { said }, command))
    }

    /// Copy a build into quis's own folder and make it the current one.
    pub fn bring_build(&mut self, build: &Build) -> Result<Build, String> {
        let brought = self.store_build(build)?;
        self.point_at(&brought.id)?;
        self.record.build = Some(brought.id.clone());
        Ok(brought)
    }

    pub fn build_dir(&self, id: &str) -> PathBuf {
        self.ctx.data.join("builds").join(id)
    }

    /// Copy a build into quis's own folder, checked; one that is there already is checked again.
    pub fn store_build(&mut self, build: &Build) -> Result<Build, String> {
        let to = self.build_dir(&build.id);
        if let Ok(there) = Build::read(&to) {
            if there.whole().is_ok() {
                return Ok(there);
            }
        }
        // Damaged or half there: made anew.
        let _ = made::build(&to).remove();
        self.record.dirs.extend(files::missing_dirs([self.ctx.data.join("builds").as_path()]));
        build.copy(&to)
    }

    /// Make a build the current one, in one step: pi's settings name it through this link.
    pub fn point_at(&self, id: &str) -> Result<(), String> {
        let link = self.ctx.data.join("current");
        let new = self.ctx.data.join(format!(".current-{}", std::process::id()));
        let _ = std::fs::remove_file(&new);
        let cannot = |e: std::io::Error| format!("can't write {} ({})", link.display(), e.kind());
        std::os::unix::fs::symlink(Path::new("builds").join(id), &new).map_err(cannot)?;
        std::fs::rename(&new, &link).map_err(cannot)
    }

    // ---- an item ------------------------------------------------------------------------------------

    /// Write an item down before anything of it changes: its files as they are.
    fn open(&mut self, id: &str, folder: &Path) -> Result<(), String> {
        let (mut files, dirs) = places(self.ctx, id, folder);
        // Claude Code writes its state all the time: it is kept only while the plugin is taken out.
        files.retain(|f| file_name(f) != ".claude.json");
        self.open_with(id, folder, &files, &dirs)
    }

    fn open_with(&mut self, id: &str, folder: &Path, files: &[PathBuf], dirs: &[PathBuf]) -> Result<(), String> {
        let store = self.book.store();
        let files = files.iter().map(|f| store.keep(f)).collect::<Result<Vec<_>, _>>()?;
        let dirs = files::missing_dirs(dirs.iter().map(PathBuf::as_path));
        self.record.items.insert(id.into(), Item { how: How::Added, doing: true, at: now(), folder: folder.into(), files, dirs });
        self.save()
    }

    /// Write down that it is done.
    fn close(&mut self, id: &str) -> Result<(), String> {
        self.record.items.get_mut(id).into_iter().for_each(|item| item.doing = false);
        self.save()
    }

    /// An item that one of quis's own commands put there before this setup: written down as found, so that
    /// an uninstall takes it out too.
    pub fn found(&mut self, m: &Machine, id: &str) -> Result<(), String> {
        let (folder, mut files) = match (m.logins.iter().find(|l| l.id == id), &m.codex, &m.pi) {
            (Some(l), _, _) => (l.dir.clone(), Vec::new()),
            (_, Some(c), _) if id == "codex" => (c.dir.clone(), Vec::new()),
            (_, _, Some(p)) if id == "pi" => (p.dir.clone(), Vec::new()),
            _ => return Ok(()),
        };
        if id.starts_with("claude-code") {
            files.extend(self.earlier_settings(&folder));
        }
        self.record.items.insert(id.into(), Item { how: How::Found, doing: false, at: now(), folder, files, dirs: Vec::new() });
        self.save()
    }

    /// The settings of a login as `quis setup claude-code-plugin` found them, where it kept them.
    fn earlier_settings(&self, dir: &Path) -> Option<files::Kept> {
        let v: Value = serde_json::from_slice(&files::read(&plugin_backup(self.ctx)).ok()??).ok()?;
        if v["config_dir"].as_str().map(Path::new) != Some(dir) {
            return None;
        }
        let before = match v["existed"] == true {
            true => Some(files::Was { sha256: self.book.store().put_in(v["text"].as_str()?.as_bytes()).ok()?, mode: v["mode"].as_u64()? as u32, changed: 0, links: 0, attributes: Vec::new() }),
            false => None,
        };
        Some(files::Kept { path: dir.join("settings.json"), before, after: None })
    }

    // ---- adding -------------------------------------------------------------------------------------

    /// Set quis up for a tool. `Err`: why it didn't work; the caller takes it out again.
    pub fn add(&mut self, m: &Machine, id: &str) -> Result<(), String> {
        let quis = self.quis(m)?;
        if let Some(l) = m.logins.iter().find(|l| l.id == id) {
            let cli = m.claude_cli().ok_or("Claude Code isn't there any more")?.path.display().to_string();
            self.open(id, &l.dir)?;
            quis_setup(&quis, &["claude-code-plugin", "--yes", "--claude", &cli], On::Login(l))?;
        } else if let (Some(c), "codex") = (&m.codex, id) {
            self.open(id, &c.dir)?;
            quis_setup(&quis, &["codex", "--yes", "--port", &codex_port()], On::Codex(&c.dir))?;
        } else if let (Some(p), "pi") = (&m.pi, id) {
            let build = own_build(self.ctx)?;
            if !build.has_pi() {
                return Err("this quis came without its extension for pi".into());
            }
            self.bring_build(&build)?;
            self.open(id, &p.dir)?;
            let mut c = Command::new(&p.program.path);
            c.arg("install").arg(self.ctx.data.join("current").join(pieces::AAM_PI)).current_dir(&self.ctx.home).env("PI_CODING_AGENT_DIR", &p.dir).env("PI_SKIP_VERSION_CHECK", "1").env("PI_TELEMETRY", "0");
            let ran = run::run(c, WAIT).map_err(|e| format!("pi can't be started ({})", e.kind()))?;
            if !ran.ok() {
                return Err(ran.said());
            }
        } else if id == "path" {
            self.add_path()?;
        } else if app::is_one(id) {
            let build = own_build(self.ctx)?;
            let to = app::place(self.ctx).ok_or("there is no app for this system")?;
            // Before it is written down: what is there is somebody's, and putting this back mustn't remove it.
            if id == app::APP && to.symlink_metadata().is_ok() && !app::is_older(&to) {
                return Err(format!("something is at {} already", self.ctx.show(&to)));
            }
            self.open(id, &to)?;
            self.add_app(id, &build)?;
        } else {
            return Err("it isn't there any more".into());
        }
        self.close(id)
    }

    fn add_path(&mut self) -> Result<(), String> {
        let all: Vec<PathBuf> = super::plan::path_files(self.ctx, &self.ctx.home.join(".local/bin")).into_iter().filter(|f| !super::plan::is_a_link(f)).collect();
        let folder = all.first().ok_or("quis doesn't know your shell's files")?.parent().unwrap_or(&self.ctx.home).to_path_buf();
        self.open_with("path", &folder, &all, &[])?;
        let mut new = Vec::new();
        for file in &all {
            let mut text = with_newline(&files::read(file)?.unwrap_or_default());
            text.extend_from_slice(path_line().as_bytes());
            let kept = self.record.items.get_mut("path").and_then(|i| i.files.iter_mut().find(|k| k.path == *file)).ok_or("the record lost it")?;
            kept.after = Some(files::sha256(&text));
            new.push((file, text, kept.before.as_ref().map_or(0o644, |w| w.mode)));
        }
        self.save()?;
        new.iter().try_for_each(|(file, text, mode)| files::write(file, text, *mode))
    }

    // ---- taking out ---------------------------------------------------------------------------------

    /// Take an item out and forget it. What it says is for a person: what was left, and why. `Err`: it is
    /// still there, and stays in the record.
    pub fn take_out(&mut self, m: &Machine, id: &str) -> Result<Vec<String>, String> {
        let Some(item) = self.record.items.get(id) else { return Ok(Vec::new()) };
        let (item, strange) = honest(self.ctx, id, item);
        let mut said: Vec<String> = strange.iter().map(|p| format!("quis's record names {}, which setup never writes: left alone.", self.ctx.show(p))).collect();
        if id.starts_with("claude-code") {
            self.take_out_login(m, id, &item, &mut said)?;
        } else if id == "codex" {
            if self.codex_is_there(&item) {
                quis_setup(&self.quis(m).unwrap_or_else(|_| self.ctx.exe.clone()), &["codex", "--undo"], On::Codex(&item.folder))?;
            }
            self.put_back(&item, &|_, _| false, &mut said)?;
        } else if id == "pi" {
            self.take_out_pi(m, &item, &mut said)?;
        } else if app::is_one(id) {
            self.take_out_app(id, &mut said)?;
        } else if id == "path" {
            self.put_back(&item, &|_, _| false, &mut said)?;
            // Changed since: only setup's line goes.
            for f in &item.files {
                if let Some(now) = files::read(&f.path)?.filter(|b| contains(b, MARK.as_bytes())) {
                    files::rewrite(&f.path, &without_line(&now))?;
                }
            }
        }
        files::remove_empty(&item.dirs);
        self.record.items.remove(id);
        self.record.tests.remove(id);
        self.save()?;
        Ok(said)
    }

    /// Whether anything of `quis setup codex` is there to undo.
    fn codex_is_there(&self, item: &Item) -> bool {
        let traces = [self.ctx.config.join("codex-setup.json"), system::service_file(&service::CODEX, &self.ctx.home), item.folder.join("config.toml.quis-backup")];
        traces.iter().any(|p| p.symlink_metadata().is_ok())
    }

    fn put_back(&self, item: &Item, leftover: &files::Leftover, said: &mut Vec<String>) -> Result<(), String> {
        let store = self.book.store();
        for f in &item.files {
            if store.put_back(f, leftover)? == Put::Left {
                said.push(format!("{} was changed since, so it stays as it is now, without quis.", self.ctx.show(&f.path)));
            }
        }
        Ok(())
    }

    fn take_out_login(&mut self, m: &Machine, id: &str, item: &Item, said: &mut Vec<String>) -> Result<(), String> {
        let default = self.ctx.by_home(&item.folder) == self.ctx.home.join(".claude");
        let state = look::state_file(self.ctx, &item.folder);
        // Kept in the record, so that one that is cut off here goes on from what was there before it.
        let state_before = match item.files.iter().find(|f| f.path == state) {
            Some(kept) => Some(kept.clone()),
            None => {
                let kept = self.book.store().keep(&state).ok().filter(|k| k.before.is_some());
                if let (Some(kept), Some(item)) = (&kept, self.record.items.get_mut(id)) {
                    item.files.push(kept.clone());
                    self.save()?;
                }
                kept
            }
        };
        // Sent through a proxy by `quis setup claude-code`: its own undo puts that back.
        if let Some(l) = m.logins.iter().find(|l| l.id == id).filter(|l| l.route.is_some()) {
            quis_setup(&self.quis(m).unwrap_or_else(|_| self.ctx.exe.clone()), &["claude-code", "--undo"], On::Login(l))?;
        }
        let names_quis = |path: &Path| files::read(path).ok().flatten().is_some_and(|b| contains(&b, claude_plugin::MARKETPLACE.as_bytes()));
        let mut named: Vec<&str> = LOGIN_FILES.into_iter().filter(|f| names_quis(&item.folder.join(f))).collect();
        // Claude Code's own command first: it knows what else it keeps. Without it, or where it can't,
        // quis takes its own entries out of the files. A login whose folder is gone isn't made again by asking.
        if let Some(cli) = m.claude_cli().filter(|_| item.folder.is_dir()) {
            if let Err(why) = claude_plugin::take_out(&cli.path, (!default).then_some(item.folder.as_path())) {
                tracing::debug!(why, "claude plugin uninstall");
            }
        }
        for f in &item.files {
            // The old command's own copy of the settings goes when quis does: nobody else reads it.
            if f.path == plugin_backup(self.ctx) || f.path == state {
                continue;
            }
            let leftover = |now: &[u8], before: Option<&[u8]>| login_leftover(&file_name(&f.path), now, before);
            match self.book.store().put_back(f, &leftover)? {
                Put::Left => said.push(format!("{} was changed since, so it stays as it is now, without quis.", self.ctx.show(&f.path))),
                // As it was, whatever of quis's that held: done with it.
                Put::Back | Put::Same => {
                    named.retain(|n| item.folder.join(n) != f.path);
                    said.extend(files::lost(f).map(|what| format!("{}: {what}.", self.ctx.show(&f.path))));
                }
            }
        }
        // Whatever is left of quis in files that changed since, or that nobody kept.
        for name in named {
            let path = item.folder.join(name);
            let kept = item.files.iter().find(|f| f.path == path);
            let Some(now) = files::read(&path).ok().flatten() else { continue };
            let before = kept.and_then(|k| k.before.as_ref()).and_then(|w| serde_json::from_slice::<Value>(&self.book.store().content(&w.sha256).ok()?).ok());
            if let Some(clean) = without_quis(name.rsplit('/').next().unwrap_or(name), &now, before.as_ref()) {
                if serde_json::from_slice::<Value>(&now).ok().as_ref() != Some(&clean) {
                    files::rewrite(&path, &serde_json::to_vec_pretty(&clean).unwrap_or_default())?;
                }
            }
        }
        // Claude Code notes that the plugin was uninstalled, so as not to offer it again: quis's note.
        if let Some(kept) = state_before {
            self.book.store().put_back(&kept, &|now, before| before.is_some_and(|b| only_declined(b, now)))?;
        }
        for copies in made::plugin_copies(&item.folder) {
            if !copies.remove()? {
                said.push(format!("{} holds something that isn't quis's, so it stays.", self.ctx.show(&copies.dir)));
            }
        }
        // The plugin's folder and the old command's copy are shared by every login: they go with the last.
        let others = claude_plugin::used_by(&self.ctx.home, &self.ctx.data.join("claude-code-plugin"), &item.folder);
        if others.is_empty() && !self.record.items.iter().any(|(other, _)| other != id && other.starts_with("claude-code")) {
            made::plugin_folder(&self.ctx.data).remove()?;
            let _ = std::fs::remove_file(plugin_backup(self.ctx));
        }
        Ok(())
    }

    fn take_out_pi(&self, m: &Machine, item: &Item, said: &mut Vec<String>) -> Result<(), String> {
        let ours = self.ctx.data.join("current").join(pieces::AAM_PI);
        let settings = item.folder.join("settings.json");
        let folder = item.folder.clone();
        let without = move |bytes: &[u8]| without_package(bytes, &folder, &ours);
        let leftover = |now: &[u8], before: Option<&[u8]>| pi_leftover(self.ctx, &item.folder, now, before);
        self.put_back(item, &leftover, said)?;
        // Changed since, or never kept: pi takes its own entry out, and where it can't, quis does.
        let has = |b: &[u8]| without(b).is_some_and(|w| serde_json::from_slice::<Value>(b).ok() != Some(w));
        if files::read(&settings)?.is_some_and(|b| has(&b)) {
            if let Some(p) = &m.pi {
                let mut c = Command::new(&p.program.path);
                c.arg("remove").arg(self.ctx.data.join("current").join(pieces::AAM_PI)).current_dir(&self.ctx.home).env("PI_CODING_AGENT_DIR", &item.folder).env("PI_SKIP_VERSION_CHECK", "1");
                let _ = run::run(c, WAIT);
            }
            if let Some(now) = files::read(&settings)?.filter(|b| has(b)) {
                let clean = without(&now).unwrap_or_default();
                files::rewrite(&settings, &serde_json::to_vec_pretty(&clean).unwrap_or_default())?;
            }
        }
        Ok(())
    }

    /// Remove what a quis that was killed left: files half written, an app half copied.
    pub fn sweep(&self, m: &Machine) {
        for file in leftovers(self.ctx, m, &self.record) {
            let _ = std::fs::remove_file(file);
        }
        app::sweep(self.ctx);
    }

    /// Put back what a setup that was cut off left half done. Says what it did.
    pub fn recover(&mut self, m: &Machine) -> Result<Vec<String>, String> {
        let half: Vec<String> = self.record.items.iter().filter(|(_, i)| i.doing).map(|(id, _)| id.clone()).collect();
        for id in &half {
            self.take_out(m, id)?;
        }
        Ok(half)
    }
}

/// A path for a shell to read.
pub fn quoted(path: &str) -> String {
    if path.bytes().all(|b| b.is_ascii_alphanumeric() || b"/._-~".contains(&b)) {
        path.into()
    } else {
        format!("'{}'", path.replace('\'', r"'\''"))
    }
}

/// quis's folder comes last: another program there, an older copy of a tool say, takes no other's place.
fn path_line() -> String {
    format!("export PATH=\"$PATH:$HOME/.local/bin\"  {MARK}\n")
}

/// The line that builds before 2026-12-24 wrote.
fn earlier_path_line() -> String {
    format!("export PATH=\"$HOME/.local/bin:$PATH\"  {MARK}\n")
}

fn contains(text: &[u8], part: &[u8]) -> bool {
    text.windows(part.len()).any(|w| w == part)
}

/// A shell file without setup's line.
fn without_line(text: &[u8]) -> Vec<u8> {
    text.split_inclusive(|b| *b == b'\n').filter(|l| !contains(l, MARK.as_bytes())).flatten().copied().collect()
}

/// A text whose last line ends, so that another can follow it.
fn with_newline(text: &[u8]) -> Vec<u8> {
    let mut text = text.to_vec();
    if !text.is_empty() && !text.ends_with(b"\n") {
        text.push(b'\n');
    }
    text
}

/// One of Claude Code's JSON files without what quis's plugin has there. `before`: the file as it was; a
/// key it had, even empty, stays.
fn without_quis(name: &str, now: &[u8], before: Option<&Value>) -> Option<Value> {
    let mut v: Value = serde_json::from_slice(now).ok()?;
    let map = v.as_object_mut()?;
    let keys: &[(&str, &str)] = match name {
        "settings.json" => &[("extraKnownMarketplaces", claude_plugin::MARKETPLACE), ("enabledPlugins", claude_plugin::PLUGIN_ID), ("pluginConfigs", claude_plugin::PLUGIN_ID)],
        "installed_plugins.json" => &[("plugins", claude_plugin::PLUGIN_ID)],
        "known_marketplaces.json" => {
            map.remove(claude_plugin::MARKETPLACE);
            return Some(v);
        }
        _ => return None,
    };
    for (key, ours) in keys {
        if let Some(inner) = map.get_mut(*key).and_then(Value::as_object_mut) {
            inner.remove(*ours);
            let had = before.is_some_and(|b| b.get(*key).is_some());
            if inner.is_empty() && !had && name == "settings.json" {
                map.remove(*key);
            }
        }
    }
    Some(v)
}

/// A file with nothing of anybody's in it, as Claude Code leaves one behind.
fn is_empty(name: &str, v: &Value) -> bool {
    match name {
        "installed_plugins.json" => v["plugins"].as_object().is_some_and(|p| p.is_empty()),
        _ => v.as_object().is_some_and(|m| m.is_empty()),
    }
}

/// Whether the only change is that Claude Code noted quis's plugin as one not to offer.
fn only_declined(before: &[u8], now: &[u8]) -> bool {
    let (Ok(before), Ok(mut now)) = (serde_json::from_slice::<Value>(before), serde_json::from_slice::<Value>(now)) else { return false };
    if let Some(list) = now["declinedPlugins"].as_array_mut() {
        list.retain(|p| p != claude_plugin::PLUGIN_ID);
        if list.is_empty() && before.get("declinedPlugins").is_none() {
            now.as_object_mut().map(|m| m.remove("declinedPlugins"));
        }
    }
    now == before
}

/// pi's settings without setup's package.
fn without_package(bytes: &[u8], folder: &Path, ours: &Path) -> Option<Value> {
    let mut v: Value = serde_json::from_slice(bytes).ok()?;
    if let Some(list) = v.get_mut("packages").and_then(Value::as_array_mut) {
        list.retain(|p| p.as_str().or_else(|| p["source"].as_str()).is_none_or(|s| super::normal(&folder.join(s)) != ours));
    }
    v.is_object().then_some(v)
}

/// pi writes an empty list where there was none.
fn with_no_packages(before: &Value) -> Value {
    let mut v = before.clone();
    if v.get("packages").is_none() {
        v["packages"] = Value::Array(Vec::new());
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn bytes(v: Value) -> Vec<u8> {
        serde_json::to_vec_pretty(&v).unwrap()
    }

    #[test]
    fn a_path_a_shell_reads_as_one_word() {
        assert_eq!(quoted("/srv/jane/.local/bin/quis"), "/srv/jane/.local/bin/quis");
        assert_eq!(quoted("/srv/jane doe/it's/quis"), r"'/srv/jane doe/it'\''s/quis'");
    }

    #[test]
    fn only_quiss_entries_leave_claude_codes_files() {
        let market = json!({"source": {"source": "directory", "path": "/x"}});
        let settings = json!({"model": "m", "extraKnownMarketplaces": {"archangel-michael": market, "theirs": market}, "enabledPlugins": {"quis@archangel-michael": true}});
        let clean = without_quis("settings.json", &bytes(settings.clone()), None).unwrap();
        assert_eq!(clean, json!({"model": "m", "extraKnownMarketplaces": {"theirs": market}}));
        // A key the person had, though empty, stays.
        let had = json!({"enabledPlugins": {}});
        assert_eq!(without_quis("settings.json", &bytes(settings), Some(&had)).unwrap()["enabledPlugins"], json!({}));
        let installed = json!({"version": 2, "plugins": {"quis@archangel-michael": [1], "a@b": [2]}});
        assert_eq!(without_quis("installed_plugins.json", &bytes(installed), None).unwrap(), json!({"version": 2, "plugins": {"a@b": [2]}}));
        assert_eq!(without_quis("known_marketplaces.json", &bytes(json!({"archangel-michael": 1, "x": 2})), None).unwrap(), json!({"x": 2}));
        assert!(without_quis("other.json", b"{}", None).is_none() && without_quis("settings.json", b"{", None).is_none());
        assert!(is_empty("installed_plugins.json", &json!({"version": 2, "plugins": {}})) && is_empty("settings.json", &json!({})));
        assert!(!is_empty("installed_plugins.json", &json!({"version": 2, "plugins": {"a@b": []}})) && !is_empty("settings.json", &json!({"a": 1})));
    }

    #[test]
    fn a_note_of_the_uninstall_is_quiss_and_nothing_else_is() {
        let before = json!({"n": 1});
        assert!(only_declined(&bytes(before.clone()), &bytes(json!({"n": 1, "declinedPlugins": ["quis@archangel-michael"]}))));
        assert!(!only_declined(&bytes(before.clone()), &bytes(json!({"n": 2, "declinedPlugins": ["quis@archangel-michael"]}))));
        assert!(!only_declined(&bytes(before), &bytes(json!({"n": 1, "declinedPlugins": ["quis@archangel-michael", "a@b"]}))));
        let had = json!({"declinedPlugins": ["a@b"]});
        assert!(only_declined(&bytes(had), &bytes(json!({"declinedPlugins": ["a@b", "quis@archangel-michael"]}))));
    }

    #[test]
    fn only_setups_package_leaves_pis_settings() {
        let folder = Path::new("/h/.pi/agent");
        let ours = Path::new("/h/.local/share/quis/current/aam-pi/node_modules/@archangelmichael/aam-pi");
        let ours_there = "../../.local/share/quis/current/aam-pi/node_modules/@archangelmichael/aam-pi";
        let now = json!({"theme": "dark", "packages": ["npm:x", ours_there, {"source": ours_there}, {"source": "npm:y"}]});
        assert_eq!(without_package(&bytes(now), folder, ours).unwrap(), json!({"theme": "dark", "packages": ["npm:x", {"source": "npm:y"}]}));
        assert_eq!(with_no_packages(&json!({"a": 1})), json!({"a": 1, "packages": []}));
        assert_eq!(with_no_packages(&json!({"packages": ["x"]})), json!({"packages": ["x"]}));
    }

    #[test]
    fn the_path_line_comes_out_of_a_file_that_was_changed_since() {
        let before = b"export A=1".to_vec();
        for line in [earlier_path_line(), path_line()] {
            assert_eq!(without_line(&[with_newline(&before), line.into_bytes()].concat()), b"export A=1\n");
        }
        let now = [with_newline(&before), path_line().into_bytes()].concat();
        let edited = [now, b"export B=2\n".to_vec()].concat();
        assert_eq!(without_line(&edited), b"export A=1\nexport B=2\n");
    }
}
