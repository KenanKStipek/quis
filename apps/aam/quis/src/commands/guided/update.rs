//! `quis update`: all pieces of quis together, never one alone.
//!
//! The build that is there is kept first. Then quis, the plugin of every login, the proxies and pi's
//! extension change to the new one, each tool is tested as setup tests it, and when one doesn't protect
//! that did before, everything goes back by itself. `quis update --back` does that by hand.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use serde_json::json;

use super::act::{self, Acts};
use super::app;
use super::check::Outcome;
use super::files;
use super::look::Machine;
use super::out::{self, Ended, Out};
use super::pieces::{self, Build};
use super::plan::{self, is_program, put_plugin, restart_service, Restart, What};
use super::record::{now, Record, Updating};
use super::standing::{self, By, State};
use super::{made, run, system, Ctx};

const COMMAND: &str = "quis update";
const FORMAT: u32 = 1;

#[derive(Debug, clap::Args)]
pub struct UpdateArgs {
    /// A folder with a build of quis, as an installer brings one.
    #[arg(long, value_name = "FOLDER", conflicts_with = "back")]
    pub from: Option<PathBuf>,
    /// Go back to the build before this one.
    #[arg(long)]
    pub back: bool,
    /// Agree without being asked.
    #[arg(long, conflicts_with = "plan")]
    pub yes: bool,
    /// Say what would change, and change nothing.
    #[arg(long)]
    pub plan: bool,
    /// Print JSON, for a program (with --plan or --yes).
    #[arg(long)]
    pub json: bool,
}

/// A tool whose piece changes with quis.
struct Used {
    id: String,
    name: String,
    by: By,
}

/// Every tool that uses a piece of quis's own.
fn used(ctx: &Ctx, m: &Machine, record: &Record) -> Vec<Used> {
    // A person's own pi that loads setup's extension changes with it too.
    let follows = |s: &standing::Standing| s.id == "pi" && m.pi.as_ref().and_then(|p| p.extension.as_ref()).is_some_and(|e| e.ours);
    let by = |s: &standing::Standing| if follows(s) { Some(By::Extension) } else { s.by.filter(|b| *b != By::Own) };
    standing::all(ctx, m, record).into_iter().filter_map(|s| by(&s).map(|by| Used { id: s.id, name: s.name, by })).collect()
}

/// What is wrong with the pieces, though quis itself stays: an installer or a package manager changed quis
/// alone.
fn behind(ctx: &Ctx, m: &Machine, record: &Record) -> bool {
    standing::all(ctx, m, record).iter().any(|s| s.state == State::NotWorking && matches!(s.code, "old_piece" | "old_program"))
}

/// Which build to change to.
fn target(ctx: &Ctx, args: &UpdateArgs, m: &Machine, record: &Record) -> Result<Option<Build>, String> {
    if args.back {
        let id = record.before.as_ref().ok_or("there is no build to go back to: quis keeps the one before an update")?;
        let id = Some(id).filter(|id| made::is_build_id(id)).ok_or("quis's record names a build that can't be one")?;
        let build = Build::read(&ctx.data.join("builds").join(id))?;
        return build.whole().map(|()| Some(build));
    }
    if let Some(from) = &args.from {
        let from = std::path::absolute(from).map_err(|e| format!("{} can't be used ({})", from.display(), e.kind()))?;
        let inside = from.join("Contents/Resources/quis");
        let dir = if !from.join(pieces::MANIFEST).exists() && inside.join(pieces::MANIFEST).exists() { inside } else { from };
        return Build::read(&dir).map(Some);
    }
    if m.quis.running_other {
        // The quis of an installer or a new app, run from where it lies: it puts itself in place.
        return match pieces::beside(&ctx.exe) {
            Some(b) => Ok(Some(b)),
            None => Build::alone(&ctx.exe, env!("CARGO_PKG_VERSION")).map(Some),
        };
    }
    Ok(None)
}

pub fn exec(ctx: &Ctx, args: &UpdateArgs) -> i32 {
    let json = args.json;
    if json && !args.plan && !args.yes {
        return out::fail(COMMAND, true, "usage", "--json goes with --plan or --yes");
    }
    if args.yes {
        if let Err(code) = out::agreed(COMMAND, json) {
            return code;
        }
    }
    let record = match ctx.book().read() {
        Ok(r) => r,
        Err(why) => return out::fail(COMMAND, json, "record", &why),
    };
    let m = Machine::look(ctx, &record);
    let Some((path, digest)) = m.quis.installed.clone() else {
        return out::fail(COMMAND, json, "not_installed", &format!("quis isn't set up on this computer yet. Run {} setup", standing::typed(ctx, &m)));
    };
    let cut_off = record.updating.is_some();
    let target = match target(ctx, args, &m, &record) {
        Ok(t) => t,
        Err(why) => return out::fail(COMMAND, json, "build", &why),
    };
    let tools = used(ctx, &m, &record);
    let now = act::current_build(ctx).filter(|b| b.quis() == digest);
    // With its article, as a sentence has it.
    let now_name = match &now {
        Some(b) => format!("quis {}", b.name()),
        None if m.quis.not_ours => pieces::ANOTHER_PROGRAM.to_string(),
        None => format!("quis {} ({})", env!("CARGO_PKG_VERSION"), &digest[..8]),
    };
    let is_older = !args.back && target.as_ref().zip(now.as_ref()).is_some_and(|(to, from)| to.is_older_than(from));
    // The same build, with every piece in place: nothing to do.
    let same = target.as_ref().is_none_or(|b| b.quis() == digest && record.build.as_ref().is_none_or(|id| *id == b.id));
    let nothing = !cut_off && same && !behind(ctx, &m, &record);
    if let Some(why) = m.claude_too_old(ctx).filter(|_| !nothing && !cut_off && tools.iter().any(|t| t.by == By::Plugin)) {
        // Only Claude Code itself can put the plugin in, and this one couldn't.
        return out::fail(COMMAND, json, "claude_too_old", &format!("{why}, then quis update"));
    }
    if let Some(b) = target.as_ref().filter(|_| !nothing) {
        if tools.iter().any(|t| t.by == By::Extension) && !b.has_pi() {
            return out::fail(COMMAND, json, "no_pi", &pi_needs_it(ctx, &m, args.back));
        }
        if b.quis() != digest && path.symlink_metadata().is_ok_and(|m| m.file_type().is_symlink()) {
            let to = path.canonicalize().unwrap_or_default();
            let why = format!("{} is a link to {}, put there by another program or by hand. Update that one, then run quis update: it brings the other pieces along", ctx.show(&path), ctx.show(&to));
            return out::fail(COMMAND, json, "managed", &why);
        }
        if b.quis() != digest && !writable(&path) {
            let why = format!("{} belongs to the system. Update it the way it was installed, then run quis update: it brings the other pieces along", ctx.show(&path));
            return out::fail(COMMAND, json, "managed", &why);
        }
    }
    let line = match (&target, cut_off, nothing) {
        (_, true, _) => "An update was cut off. This goes back to the build from before it.".to_string(),
        (_, _, true) => format!("{now_name} is in place, with all its pieces. It never looks for a newer one by itself. To get the newest: {THE_LINE}"),
        (Some(b), ..) if args.back => format!("Goes back from {now_name} to {}.", b.name()),
        (Some(b), ..) if m.quis.not_ours => format!("Puts quis {} in place of {now_name}, {}.", b.name(), ctx.show(&path)),
        (Some(b), ..) if b.quis() != digest => format!("Changes {now_name} to {}{}.", b.name(), if is_older { ", which is older" } else { "" }),
        _ => format!("{now_name} is in place. Some of its pieces are of an older build: this brings them along."),
    };
    let line = if nothing { with_nothing_protected(ctx, &m, &record, line) } else { line };
    let names: Vec<&str> = tools.iter().map(|t| t.name.as_str()).collect();
    let paused = untested(&m, &tools).filter(|_| !nothing);
    let codex = in_codex(&m, &tools).filter(|_| !nothing);
    if args.plan || nothing {
        if json && !args.plan {
            let out = Out::new(true);
            out.start(COMMAND, &[]);
            return out.end(&[], &line);
        }
        if json {
            tell!(
                "{}",
                json!({"v": FORMAT, "act": if nothing { "nothing" } else if cut_off { "go_back" } else if args.back { "back" } else if target.is_some() { "update" } else { "finish" },
                    "from": now_name.strip_prefix("quis ").unwrap_or(&now_name), "to": target.as_ref().map(Build::name), "tools": tools.iter().map(|t| &t.id).collect::<Vec<_>>(), "text": codex.iter().chain(&paused).fold(line, |line, p| format!("{line} {p}")), "is_older": is_older && !nothing && !cut_off, "can_go_back": record.before.is_some()})
            );
        } else {
            tell!("{line}");
            if !nothing {
                what_changes(ctx, &path, &names, cut_off || target.is_some(), paused.as_deref(), codex.as_deref());
                tell!("Nothing was changed.");
            }
        }
        return super::super::EXIT_ALLOW;
    }
    if !json {
        tell!("{line}");
        what_changes(ctx, &path, &names, cut_off || target.is_some(), paused.as_deref(), codex.as_deref());
    }
    if !args.yes {
        if !out::at_a_terminal() {
            tell!("Nothing was changed. Run it in a terminal to be asked, or with --yes.");
            return super::super::EXIT_ALLOW;
        }
        if let Err(code) = out::agreed(COMMAND, json) {
            return code;
        }
        if !matches!(out::ask("Go ahead? y for yes:").as_deref(), Some("y" | "yes")) {
            tell!("Nothing was changed.");
            return super::super::EXIT_ALLOW;
        }
        tell!("");
    }
    let book = ctx.book();
    let missing = files::missing_dirs([book.dir()]);
    let _lock = match book.lock() {
        Ok(l) => l,
        Err(why) => return out::fail(COMMAND, json, "busy", &why),
    };
    let mut record = match book.read() {
        Ok(r) => r,
        Err(why) => return out::fail(COMMAND, json, "record", &why),
    };
    record.dirs.extend(missing);
    run::stop_between_steps();
    let change = Change { acts: Acts { ctx, book, record }, m, out: Out::new(json), path, tools, by_hand: args.back, codex_learned: false };
    change.acts.sweep(&change.m);
    change.out.start(COMMAND, &change.tools.iter().map(|t| t.id.as_str()).collect::<Vec<_>>());
    if let Some(paused) = paused.filter(|_| json) {
        change.out.note("paused", &paused);
    }
    if cut_off {
        return change.finish_going_back();
    }
    change.to(target)
}

/// The one line that gets the newest quis, from its releases on GitHub, and starts its setup, or its update. quis itself never
/// asks the network for one.
pub const THE_LINE: &str = "curl -fsSL https://github.com/KenanKStipek/quis/releases/latest/download/install.sh | sh";

/// What `text` says, and that quis protects no tool here, where that is so: an update that went well sounds like more.
fn with_nothing_protected(ctx: &Ctx, m: &Machine, record: &Record, text: String) -> String {
    if standing::all(ctx, m, record).iter().any(|s| s.by.is_some()) {
        return text;
    }
    let nothing = format!("Nothing is protected yet: {} setup", standing::typed(ctx, m));
    [text, nothing].into_iter().filter(|t| !t.is_empty()).collect::<Vec<_>>().join("\n")
}

/// What can't be tested while quis is paused, and what that means for whoever says yes now.
fn untested(m: &Machine, tools: &[Used]) -> Option<String> {
    let own_pi = || m.pi.as_ref().and_then(|p| p.extension.as_ref()).is_some_and(|e| e.shell_file.is_some());
    let all: Vec<&str> = tools.iter().filter(|t| m.paused && (t.by == By::Plugin || t.id == "pi" && own_pi())).map(|t| t.name.as_str()).collect();
    let them = if all.len() == 1 { "it" } else { "them" };
    (!all.is_empty()).then(|| format!("quis is paused, so {} can't be tested now, and nothing goes back by itself for {them}: a fault of that build shows there only in the first test after the pause.", all.join(", ")))
}

/// What this changes in Codex's settings, in the words of `quis setup`: an older setup didn't let quis ask there.
fn in_codex(m: &Machine, tools: &[Used]) -> Option<String> {
    let learns = m.codex.as_ref().is_some_and(plan::learns_to_ask) && tools.iter().any(|t| t.id == "codex" && t.by == By::Proxy);
    learns.then(|| format!("Codex: {}", plan::TURNS_ON))
}

/// `whole`: quis itself changes too, so there is a build to go back to. `paused`: what can't be tested now.
fn what_changes(ctx: &Ctx, path: &Path, tools: &[&str], whole: bool, paused: Option<&str>, codex: Option<&str>) {
    let tested = if paused.is_some() { "Every other tool is" } else { "Each tool is" };
    let paused: String = codex.into_iter().chain(paused).map(|p| format!("{p}\n")).collect();
    if !whole {
        tell!("Changes together: {}. {tested} tested with a made-up key afterwards.\n{paused}", tools.join(", "));
        return;
    }
    tell!("Changes together: quis ({}){}.", ctx.show(path), tools.iter().map(|t| format!(", {t}")).collect::<String>());
    tell!("The build that is there is kept. {tested} tested with a made-up key afterwards, and if one fails, everything goes back.\n{paused}");
}

/// Whether this user may put another file at `path`.
fn writable(path: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt;
    let Some(dir) = path.parent().and_then(|d| std::ffi::CString::new(d.as_os_str().as_bytes()).ok()) else { return false };
    // SAFETY: access with a valid C string.
    unsafe { libc::access(dir.as_ptr(), libc::W_OK) == 0 }
}

/// Whether a test after a change is a reason to go back: a tool that was protected isn't shown to be any
/// more, or one that couldn't be tested before now fails. `by_hand`: the person goes back to an older
/// quis, which this test may not know how to ask: only a tool that fails counts.
fn worse(before: Option<&Outcome>, after: &Outcome, by_hand: bool) -> bool {
    let unknown = |o: &Outcome| matches!(o, Outcome::DidNotAsk(..) | Outcome::CantTest(_));
    match before.filter(|b| !unknown(b)) {
        // How well it worked before is known: now it works less well, or nobody can tell any more.
        Some(b) if !b.fails() => after.is_worse_than(b) && (!by_hand || after.fails()),
        Some(_) => false,
        None => after.fails(),
    }
}

/// A person's own pi isn't changed. They are told how it can follow by itself, and what that means for a way back.
pub fn own_pi(ctx: &Ctx, m: &Machine, record: &Record) -> Option<String> {
    let e = m.pi.as_ref().and_then(|p| p.extension.as_ref()).filter(|e| !e.ours)?;
    let current = ctx.data.join("current");
    let build = Build::read(&current).ok().filter(Build::has_pi)?;
    if build.same_pi(&e.dir) == Some(true) {
        return None;
    }
    let file = e.shell_file.clone().unwrap_or_else(|| ctx.pi_dir().join("settings.json"));
    let entry = current.join(pieces::AAM_PI).join(pieces::AAM_PI_ENTRY);
    let before = record.before.as_ref().filter(|id| made::is_build_id(id)).and_then(|id| Build::read(&ctx.data.join("builds").join(id)).ok());
    // The extension that it would load then is gone with the build that brought it.
    let back = if before.is_some_and(|b| !b.has_pi()) { " Wait with that until you are content with this build: quis update --back needs your pi as it is now." } else { "" };
    Some(format!("pi: what you load in {} is of another build. To have it follow every update, point it at {}.{back}", ctx.show(&file), ctx.show(&entry)))
}

/// Why a build without an extension for pi can't be put in place here, and how to go on.
fn pi_needs_it(ctx: &Ctx, m: &Machine, back: bool) -> String {
    let own = m.pi.as_ref().and_then(|p| p.extension.as_ref()).and_then(|e| e.shell_file.as_ref());
    let how = match own {
        Some(file) => format!("your own pi in {} loads quis's here. Have it load what it loaded before, or nothing of quis's", ctx.show(file)),
        None => format!("pi loads quis's here. Take it out with pi remove {}", act::quoted(&ctx.data.join("current").join(pieces::AAM_PI).display().to_string())),
    };
    let (which, again) = if back { ("the build before this one", "quis update --back") } else { ("that build", "this") };
    format!("{which} has no extension for pi, and {how}, then run {again} again")
}

struct Change<'a> {
    acts: Acts<'a>,
    m: Machine,
    out: Out,
    /// Where quis lies.
    path: PathBuf,
    tools: Vec<Used>,
    /// `--back`.
    by_hand: bool,
    /// Codex's settings let quis ask since this update.
    codex_learned: bool,
}

impl Change<'_> {
    /// Change to `target`; without one, bring the pieces along with the quis that is there.
    fn to(mut self, target: Option<Build>) -> i32 {
        // The quis in place is another than its pieces came with, and is what the target brings: only the
        // pieces change.
        let digest = self.m.quis.installed.as_ref().map(|(_, d)| d.clone()).unwrap_or_default();
        let replaced = act::current_build(self.acts.ctx).is_some_and(|b| b.quis() != digest);
        let target = match target {
            Some(t) if !(replaced && t.quis() == digest) => t,
            Some(t) => return self.bring_along(t),
            None => match act::own_build(self.acts.ctx) {
                Ok(own) => return self.bring_along(own),
                Err(why) => return self.gave_up("build", &why),
            },
        };
        self.out.step("quis", "quis", "keep", "keeping the build that is there");
        let kept = self.keep(&target);
        let (old, new) = match kept {
            Ok(both) => both,
            Err(why) => return self.gave_up("keep", &why),
        };
        let mut before = BTreeMap::new();
        for t in &self.tools {
            if run::stopped() {
                break;
            }
            self.out.step(&t.id, &t.name, "test", "testing it as it is now");
            before.insert(t.id.clone(), act::test(self.acts.ctx, &self.acts.book, &self.m, &mut self.acts.record, &t.id).0);
        }
        if run::stopped() {
            let out: Vec<&str> = self.tools.iter().filter(|t| before.get(&t.id).is_some_and(Outcome::saw_the_key)).map(|t| t.name.as_str()).collect();
            let seen = if out.is_empty() { String::new() } else { format!(". A made-up key had gone out of {} by then: don't give it anything secret", out.join(" and ")) };
            return self.gave_up("stopped", &format!("you stopped it{seen}"));
        }
        self.acts.record.updating = Some(Updating { from: Some(old.id.clone()), to: new.id.clone() });
        if let Err(why) = self.acts.save() {
            self.acts.record.updating = None;
            return self.gave_up("record", &why);
        }
        let done = self.swap(&new).and_then(|()| self.show(&before));
        match done {
            Ok(()) => {
                let r = &mut self.acts.record;
                if old.id != new.id {
                    r.before = Some(old.id.clone());
                }
                (r.build, r.updating, r.updated) = (Some(new.id.clone()), None, now());
                if let Err(why) = self.acts.save() {
                    self.out.note("record", &format!("It is done, and couldn't be written down: {}", out::sentence(&why)));
                }
                self.tidy();
                self.out.result("quis", "quis", Ended::Done, "updated", &format!("{} is in place, with all its pieces.", new.name()), &[]);
                let restart = self.restart();
                if let Some(advice) = own_pi(self.acts.ctx, &self.m, &self.acts.record) {
                    self.out.note("own_pi", &advice);
                }
                let text = with_nothing_protected(self.acts.ctx, &self.m, &self.acts.record, restart.text());
                self.out.end_with(&restart.all(), &text, &standing::brought(self.acts.ctx, &self.m, &self.acts.record))
            }
            Err(why) => {
                self.out.note("going_back", &format!("{} Going back.", out::sentence(&why)));
                self.go_back(&old, &before, false)
            }
        }
    }

    /// Another program changed quis itself: a package manager, or a person. The pieces follow it. There is no
    /// quis to go back to, and pieces of two builds are the one thing that may not be: so nothing goes back.
    fn bring_along(mut self, build: Build) -> i32 {
        if !build.has_pi() && self.tools.iter().any(|t| t.by == By::Extension) {
            return self.gave_up("no_pi", "the quis in place lies alone, and pi uses quis's extension: the pieces must all be of one build. Run quis update --from the folder this quis came in");
        }
        let new = match self.acts.store_build(&build) {
            Ok(b) => b,
            Err(why) => return self.gave_up("build", &why),
        };
        let before = self.acts.record.build.clone().filter(|id| *id != new.id);
        // Half of it would be a mix, and there is no going back from it.
        let brought = run::to_its_end(|| self.swap(&new));
        let r = &mut self.acts.record;
        (r.build, r.before, r.updated) = (Some(new.id.clone()), before.or(r.before.take()), now());
        let written = self.acts.save();
        let shown = brought.and(written).and_then(|()| self.show(&BTreeMap::new()));
        let _ = self.acts.save();
        self.tidy();
        match shown {
            Ok(()) => self.out.result("quis", "quis", Ended::Done, "updated", &format!("{} is in place, with all its pieces.", new.name()), &[]),
            Err(why) => {
                let text = format!("{} quis was changed by another program than quis update, so there is nothing to go back to. Put the quis from before back the same way, then run {} update again.", out::sentence(&why), standing::typed(self.acts.ctx, &self.m));
                self.out.result("quis", "quis", Ended::Failed, "not_all", &text, &[]);
            }
        }
        let restart = self.restart();
        let text = with_nothing_protected(self.acts.ctx, &self.m, &self.acts.record, restart.text());
        self.out.end_with(&restart.all(), &text, &standing::brought(self.acts.ctx, &self.m, &self.acts.record))
    }

    /// Keep the build that is there, and bring the new one beside it: nothing is in use of it yet.
    fn keep(&mut self, target: &Build) -> Result<(Build, Build), String> {
        let installed = files::read(&self.path)?.ok_or("quis is gone")?;
        let digest = files::sha256(&installed);
        // The build in use, when quis is of it; else quis alone, and pi uses none of setup's.
        let old = match act::current_build(self.acts.ctx).filter(|b| b.quis() == digest) {
            Some(b) => b,
            None if self.tools.iter().any(|t| t.by == By::Extension) => {
                return Err("the quis in place isn't of the same build as its other pieces, so there would be nothing whole to go back to. Run quis update --from the folder that quis came in first".into())
            }
            None => Build::alone(&self.path, if self.m.quis.not_ours { pieces::NOT_OURS } else { env!("CARGO_PKG_VERSION") })?,
        };
        let old = self.acts.store_build(&old)?;
        let new = self.acts.store_build(target)?;
        let mut c = Command::new(new.dir.join(pieces::QUIS));
        c.arg("--version");
        let ran = run::run(c, Duration::from_secs(20)).map_err(|e| format!("the new quis doesn't run on this computer ({})", e.kind()))?;
        if !ran.ok() || !ran.out.starts_with("quis ") {
            return Err("the new quis doesn't run on this computer".into());
        }
        if self.acts.record.quis.is_none() {
            // The first time setup touches a quis that somebody else put there: theirs is kept.
            let mut kept = self.acts.book.store().keep(&self.path)?;
            kept.after = Some(digest);
            self.acts.record.quis = Some(kept);
        }
        self.acts.save()?;
        Ok((old, new))
    }

    /// Put every piece of `build` in place.
    fn swap(&mut self, build: &Build) -> Result<(), String> {
        let bytes = files::read(&build.dir.join(pieces::QUIS))?.ok_or("the build has no quis")?;
        if files::sha256(&bytes) != build.quis() {
            return Err("the build's quis isn't what the build names".into());
        }
        self.out.step("quis", "quis", "swap", &format!("putting {} in place", build.name()));
        if files::read(&self.path)?.as_deref() != Some(&bytes) {
            files::write(&self.path, &bytes, 0o755)?;
        }
        if let Some(q) = &mut self.acts.record.quis {
            q.after = Some(build.quis().to_string());
        }
        self.acts.point_at(&build.id)?;
        self.acts.save()?;
        for t in &self.tools {
            match t.by {
                By::Plugin => {
                    self.out.step(&t.id, &t.name, "plugin", "putting its plugin in place");
                    put_plugin(&self.acts, &self.m, &t.id).map_err(|why| format!("{}: {why}", t.name))?;
                }
                By::Proxy => {
                    let learns = t.id == "codex" && self.m.codex.as_ref().is_some_and(plan::learns_to_ask);
                    self.codex_learned |= learns;
                    let and = if learns { ", and turning on Codex's question window" } else { "" };
                    self.out.step(&t.id, &t.name, "restart", &format!("starting quis's program for it again{and}"));
                    restart_service(self.acts.ctx, &self.m, &t.id).map_err(|why| format!("{}: {why}", t.name))?;
                }
                // pi's settings name the current build: it changed with the link.
                By::Extension | By::Own => {}
            }
            if run::cut_short() {
                return Err("You stopped it".into());
            }
        }
        match self.acts.has_app(build) {
            Ok(true) => {
                self.out.step(app::APP, "Quis app", "swap", "putting its new version in place");
                self.acts.change_app(build).map_err(|why| format!("Quis app: {why}"))?;
            }
            Ok(false) => {}
            Err(why) => self.out.note("app_stays", &format!("The Quis app stays as it is: {why}.")),
        }
        self.m = Machine::look(self.acts.ctx, &self.acts.record);
        Ok(())
    }

    /// Test every tool, and say how each came out. `Err`: one is worse than before.
    fn show(&mut self, before: &BTreeMap<String, Outcome>) -> Result<(), String> {
        let mut failed = None;
        for t in &self.tools {
            self.out.step(&t.id, &t.name, "test", "testing it with a made-up key");
            let (outcome, parts) = act::test(self.acts.ctx, &self.acts.book, &self.m, &mut self.acts.record, &t.id);
            if run::cut_short() {
                let seen = if outcome.saw_the_key() { format!(". With the new build a made-up key had gone out of {}", t.name) } else { String::new() };
                return Err(format!("You stopped it{seen}"));
            }
            let row = standing::all(self.acts.ctx, &self.m, &self.acts.record).into_iter().find(|s| s.id == t.id);
            let text = out::outcome(&t.name, &standing::typed(self.acts.ctx, &self.m), &outcome, row.as_ref().and_then(|r| r.covers.as_deref()), row.as_ref().and_then(|r| r.note.as_deref()));
            let ended = match &outcome {
                o if o.protected() => Ended::Protected,
                Outcome::DidNotAsk(..) | Outcome::CantTest(_) => Ended::NotTested,
                _ => Ended::NotProtected,
            };
            // One that was no better before isn't this update's doing.
            let bad = self.out.bad;
            self.out.shown(&t.id, &t.name, ended, outcome.code(), &text, &parts, row.as_ref());
            if worse(before.get(&t.id), &outcome, self.by_hand) {
                failed.get_or_insert_with(|| format!("{} isn't protected with the new build", t.name));
            } else {
                self.out.bad = bad;
            }
        }
        failed.map_or(Ok(()), Err)
    }

    /// Every piece of the build before, back in place, and tested. `asked`: that is what was wanted, and
    /// not the end of an update that failed.
    fn go_back(self, old: &Build, before: &BTreeMap<String, Outcome>, asked: bool) -> i32 {
        // From here on no key, and no terminal that is closed, can leave it half way.
        run::to_its_end(|| self.all_the_way_back(old, before, asked))
    }

    fn all_the_way_back(mut self, old: &Build, before: &BTreeMap<String, Outcome>, asked: bool) -> i32 {
        if let Err(why) = self.swap(old) {
            let text = format!("couldn't go back whole: {} Run {} update again: it goes on from here.", out::sentence(&why), standing::typed(self.acts.ctx, &self.m));
            self.out.result("quis", "quis", Ended::Failed, "back_failed", &text, &[]);
            return self.out.end(&[], "");
        }
        let r = &mut self.acts.record;
        (r.build, r.updating) = (Some(old.id.clone()), None);
        let written = self.acts.save();
        let shown = self.show(before);
        self.out.bad = !asked || shown.is_err() || written.is_err();
        let _ = self.acts.save();
        self.tidy();
        let (bad, text) = (self.out.bad, format!("back at {}, with all its pieces, as before the update.", old.name()));
        self.out.result("quis", "quis", if asked { Ended::Done } else { Ended::PutBack }, "went_back", &text, &[]);
        self.out.bad = bad;
        self.out.end_with(&[], "", &standing::brought(self.acts.ctx, &self.m, &self.acts.record))
    }

    /// An update was cut off: back to the build from before it.
    fn finish_going_back(self) -> i32 {
        let from = self.acts.record.updating.as_ref().and_then(|u| u.from.clone()).filter(|id| made::is_build_id(id));
        let old = from.ok_or_else(|| "the record doesn't say which build was there".to_string()).and_then(|id| Build::read(&self.acts.build_dir(&id)));
        match old.and_then(|b| b.whole().map(|()| b)) {
            Ok(old) => self.go_back(&old, &BTreeMap::new(), true),
            Err(why) => self.gave_up("build", &why),
        }
    }

    /// Delete builds that are neither in use nor the one before, and copies nobody needs.
    fn tidy(&self) {
        // The app's build stays too, when later ones brought none: its list says which files are the app's.
        // So does the one in use, whatever the record says or doesn't: pi's settings name it.
        let current = std::fs::read_link(self.acts.ctx.data.join("current")).ok().and_then(|to| Some(to.file_name()?.to_string_lossy().into_owned()));
        let keep = [current, self.acts.record.build.clone(), self.acts.record.before.clone(), app::build_in_place(self.acts.ctx)];
        for entry in std::fs::read_dir(self.acts.ctx.data.join("builds")).into_iter().flatten().flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if (made::is_build_id(&name) || name.starts_with(".new-")) && !keep.iter().any(|k| k.as_deref() == Some(&name)) {
                let _ = made::build(&entry.path()).remove();
            }
        }
        self.acts.book.sweep(&self.acts.record);
    }

    /// Nothing was changed yet.
    fn gave_up(self, code: &str, why: &str) -> i32 {
        self.tidy();
        out::fail(COMMAND, self.out.json, code, why)
    }

    /// What still runs the build before: a Claude Code session by the quis it started, a pi.
    fn restart(&self) -> Restart {
        let all = system::processes();
        let mut list = Vec::new();
        let sidecar = format!("{} sidecar", self.path.display());
        let claude = all.iter().filter(|p| p.command.starts_with(&sidecar)).count();
        if claude > 0 && self.tools.iter().any(|t| t.by == By::Plugin) {
            list.push((format!("Claude Code ({})", out::count(claude, "session")), What::ClaudeCode));
        }
        if let Some(n) = self.codex_learned.then(|| plan::running("codex")).flatten() {
            list.push((format!("Codex ({})", out::count(n, "session")), What::Codex));
        }
        let pi = all.iter().filter(|p| is_program(&p.command, "pi")).count();
        if pi > 0 && self.tools.iter().any(|t| t.by == By::Extension) {
            list.push((format!("pi ({})", out::count(pi, "session")), What::Keeps));
        }
        if self.acts.record.items.contains_key(app::APP) && app::place(self.acts.ctx).is_some_and(|a| app::is_running(&a)) {
            list.push(("the Quis app".into(), What::Keeps));
        }
        Restart(list)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn it_goes_back_when_a_tool_is_worse_off() {
        use Outcome::*;
        let s = String::new;
        for after in [WentOut, Unreadable, NothingPasses(s()), DidNotAsk(s(), None), CantTest(s())] {
            assert!(worse(Some(&Replaced), &after, false) && worse(Some(&Refused), &after, false), "{after:?}");
            // By hand, to an older quis: one that can't be asked is no reason to stop.
            let fails = !matches!(after, DidNotAsk(..) | CantTest(_));
            assert_eq!(worse(Some(&Replaced), &after, true), fails, "{after:?}");
        }
        for before in [Replaced, Refused, NotCovered(s()), WentOut, CantTest(s())] {
            assert!(!worse(Some(&before), &Replaced, false) && !worse(Some(&before), &before, false), "{before:?}");
        }
        // Less than before is worse, even where something is still protected.
        assert!(worse(Some(&Replaced), &Refused, false) && !worse(Some(&Replaced), &Refused, true) && worse(Some(&NotCovered(s())), &DidNotAsk(s(), None), false));
        // It was no better before.
        assert!(!worse(Some(&WentOut), &WentOut, false) && !worse(Some(&NothingPasses(s())), &DidNotAsk(s(), None), false));
        // Nobody knows how it was before.
        for before in [None, Some(&CantTest(s())), Some(&DidNotAsk(s(), None))] {
            assert!(worse(before, &WentOut, false) && worse(before, &NothingPasses(s()), false) && !worse(before, &CantTest(s()), false));
        }
    }
}
