//! quis's own desktop app, where the build brings one: put into the person's own Applications folder,
//! changed with quis, and taken out again. It opens at login only where the person ticked that.
//!
//! An app that lies elsewhere (`/Applications`, from a disk image) is the person's: it is named, and never
//! touched. Every path here is made of the home folder, never read from the record.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use super::act::Acts;
use super::look::Machine;
use super::made::{self, Tree};
use super::pieces::{self, Build};
use super::plan::{Act, Entry};
use super::record::Record;
use super::{run, system, Ctx};

/// The items' ids on the list.
pub const APP: &str = "app";
pub const AT_LOGIN: &str = "at-login";
/// The app's name in the system, by which its folder is told from another of that name.
const IDENTIFIER: &str = "app.archangelmichael.quis";
/// The first menu bar app, which had the same place and name.
const OLDER: &str = "app.archangelmichael.quis-menubar";
/// What a copy under way is called, in the same folder.
pub const BESIDE: &str = ".Quis.";
/// How long the app may take to say that it opens at login, or not.
const WAIT: Duration = Duration::from_secs(20);

pub fn is_one(id: &str) -> bool {
    id == APP || id == AT_LOGIN
}

/// Where setup puts it.
pub fn place(ctx: &Ctx) -> Option<PathBuf> {
    system::has_app().then(|| ctx.home.join("Applications/Quis.app"))
}

/// Whether the folder there is the app of this name in the system, and no link.
fn is(app: &Path, identifier: &str) -> bool {
    let plist = || std::fs::read_to_string(app.join("Contents/Info.plist")).unwrap_or_default();
    app.symlink_metadata().is_ok_and(|m| m.is_dir()) && plist().contains(&format!("<string>{identifier}</string>"))
}

fn is_ours(app: &Path) -> bool {
    is(app, IDENTIFIER)
}

/// Whether the older app is where the new one goes.
pub fn is_older(to: &Path) -> bool {
    is(to, OLDER)
}

/// Its lines on the list, when the build brings it and it isn't there yet.
pub fn entries(ctx: &Ctx, m: &Machine, record: &Record, build: &Build) -> Vec<Entry> {
    let Some(to) = place(ctx).filter(|_| build.has_app()) else { return Vec::new() };
    let older = is_older(&to);
    // Another one that is there is the person's, wherever it is.
    if m.app.as_ref().is_some_and(|(path, _)| !(older && *path == to)) {
        return Vec::new();
    }
    let possible = if !older && to.symlink_metadata().is_ok() { Err(format!("Something else is at {}. Move it away, then run quis setup.", ctx.show(&to))) } else { Ok(()) };
    vec![
        // One that the person threw away is offered, not taken for granted.
        Entry { ticked: possible.is_ok() && !record.items.contains_key(APP), changes: vec![ctx.show(&to)], ..entry(APP, "Quis app", if older { "Takes the place of the older Quis app in the menu bar." } else { "Puts an icon in the menu bar that shows quis working." }, possible.clone()) },
        entry(AT_LOGIN, "Open at login", "Opens the app when you log in.", possible),
    ]
}

fn entry(id: &str, name: &str, line: &str, possible: Result<(), String>) -> Entry {
    Entry { id: id.into(), name: name.into(), act: Act::Add, ticked: false, required: false, possible, line: line.into(), changes: Vec::new(), standing: None }
}

/// "Open at login" once the app itself is in place: it was on the list with it, and isn't offered again,
/// since the app has a setting for it.
pub fn after_the_app(ctx: &Ctx, id: &str) -> Option<Entry> {
    let there = id == AT_LOGIN && place(ctx).is_some_and(|to| is_ours(&to));
    there.then(|| entry(AT_LOGIN, "Open at login", "Opens the app when you log in.", Ok(())))
}

fn builds(ctx: &Ctx) -> PathBuf {
    ctx.data.join("builds")
}

/// The build's app at its place, whole or not at all. One of quis's that is there gives way.
fn copy(ctx: &Ctx, build: &Build, to: &Path) -> Result<(), String> {
    let dir = to.parent().ok_or("the app needs a folder")?;
    std::fs::create_dir_all(dir).map_err(|e| format!("can't make {} ({})", dir.display(), e.kind()))?;
    let beside = |what: &str| dir.join(format!("{BESIDE}{what}-{}", std::process::id()));
    let (new, old) = (beside("new"), beside("old"));
    let cannot = |e: std::io::Error| format!("can't write {} ({})", to.display(), e.kind());
    let done = build.copy_app(&new).and_then(|()| {
        let there = to.symlink_metadata().is_ok();
        if there {
            std::fs::rename(to, &old).map_err(cannot)?;
        }
        std::fs::rename(&new, to).map_err(|e| {
            if there {
                let _ = std::fs::rename(&old, to);
            }
            cannot(e)
        })
    });
    for left in [&new, &old] {
        let _ = made::app(left, &builds(ctx), Some(build)).remove();
    }
    done
}

/// What a copy that was killed left beside the app: `.Quis.new-<pid>` and `.Quis.old-<pid>`, the quis gone.
fn cut_off(to: &Path) -> Vec<PathBuf> {
    let name = |e: &std::fs::DirEntry| e.file_name().to_string_lossy().into_owned();
    let left = |n: &str| {
        let pid = ["new-", "old-"].iter().find_map(|w| n.strip_prefix(BESIDE)?.strip_prefix(w));
        pid.is_some_and(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) && !super::runs_still(p))
    };
    to.parent().and_then(|d| std::fs::read_dir(d).ok()).into_iter().flatten().flatten().filter(|e| left(&name(e))).map(|e| e.path()).collect()
}

/// Removes that, and first puts back an app whose place was empty when it was killed.
pub fn sweep(ctx: &Ctx) {
    let Some(to) = place(ctx) else { return };
    for left in cut_off(&to) {
        if to.symlink_metadata().is_err() && is_ours(&left) && left.to_string_lossy().contains(".old-") {
            let _ = std::fs::rename(&left, &to);
        } else {
            let _ = made::app(&left, &builds(ctx), None).remove();
        }
    }
}

/// The files that go with it, by the lists of the builds they came from.
pub fn deletes(ctx: &Ctx) -> Vec<PathBuf> {
    let Some(to) = place(ctx) else { return Vec::new() };
    let app = is_ours(&to).then(|| to.clone());
    app.into_iter().chain(cut_off(&to)).flat_map(|d| made::app(&d, &builds(ctx), None).files).collect()
}

/// Asks the app itself: only it can tell macOS that it opens at login. It shows nothing for this.
fn at_login(app: &Path, on: bool) -> Result<(), String> {
    let mut c = Command::new(app.join("Contents/MacOS").join(pieces::APP_PROGRAM));
    c.arg("--at-login").arg(if on { "on" } else { "off" });
    match run::run(c, WAIT) {
        Ok(ran) if ran.ok() => Ok(()),
        Ok(ran) => Err(ran.said()),
        Err(e) => Err(format!("the app can't be started ({})", e.kind())),
    }
}

/// Where the older app is kept while the new one has its place.
fn older(ctx: &Ctx) -> PathBuf {
    ctx.book().dir().join("older-app")
}

pub fn has_older(ctx: &Ctx) -> bool {
    is_older(&older(ctx))
}

impl Acts<'_> {
    /// Puts the older app back, where one was kept: at its place, or beside it under another name where
    /// something of the person's is there now. What it says of that is for them.
    fn older_back(&self, to: &Path, said: &mut Vec<String>) -> Result<(), String> {
        if !has_older(self.ctx) {
            return Ok(());
        }
        let beside = to.with_file_name("Quis (older).app");
        let free = |p: &Path| p.symlink_metadata().is_err();
        let Some(back) = [to, &beside].into_iter().find(|p| free(p)) else {
            said.push(format!("The older Quis app couldn't be put back, since its place is taken. It is in {}.", self.ctx.show(&older(self.ctx))));
            return Ok(());
        };
        std::fs::rename(older(self.ctx), back).map_err(|e| format!("can't put the older app back at {} ({})", self.ctx.show(back), e.kind()))?;
        if back != to {
            said.push("The older Quis app is back beside it, as Quis (older).app.".into());
        }
        Ok(())
    }

    /// Do one of the two; the record is open.
    pub fn add_app(&mut self, id: &str, build: &Build) -> Result<(), String> {
        let to = place(self.ctx).ok_or("there is no app for this system")?;
        if id == APP {
            if is_older(&to) {
                std::fs::rename(&to, older(self.ctx)).map_err(|e| format!("can't move the older app ({})", e.kind()))?;
            }
            return copy(self.ctx, build, &to);
        }
        if !is_ours(&to) {
            return Err("the app isn't there".into());
        }
        at_login(&to, true)
    }

    /// Change the app that setup put there to a build's.
    pub fn change_app(&self, build: &Build) -> Result<(), String> {
        let to = place(self.ctx).filter(|to| self.record.items.contains_key(APP) && is_ours(to));
        to.map_or(Ok(()), |to| copy(self.ctx, build, &to))
    }

    /// Whether setup's app is there and an update has to bring it along; `Err`: why this one stays.
    pub fn has_app(&self, build: &Build) -> Result<bool, &'static str> {
        let Some(to) = place(self.ctx).filter(|to| self.record.items.contains_key(APP) && is_ours(to)) else { return Ok(false) };
        if !build.has_app() {
            return Err("this build brings none");
        }
        if made::app(&to, &builds(self.ctx), None).is_shared() {
            return Err("it holds something that isn't quis's");
        }
        Ok(true)
    }

    /// Take one of the two out. What it says is for a person.
    pub fn take_out_app(&self, id: &str, said: &mut Vec<String>) -> Result<(), String> {
        let Some(to) = place(self.ctx) else { return Ok(()) };
        let Some(app) = Some(&to).filter(|a| is_ours(a)) else { return if id == APP { self.older_back(&to, said) } else { Ok(()) } };
        // The person may have turned it on in the app itself. An app that is gone would stay on the system's
        // list of what opens at login.
        if let Err(why) = at_login(app, false) {
            tracing::debug!(why, "the app and the login");
        }
        if id == APP {
            if !made::app(app, &builds(self.ctx), None).remove()? {
                said.push(format!("{} holds something that isn't quis's, so it stays.", self.ctx.show(app)));
            }
            self.older_back(&to, said)?;
            if is_running(app) {
                said.push("It still runs: quit it from its icon.".into());
            }
        }
        Ok(())
    }
}

/// Whether that app runs now.
pub fn is_running(app: &Path) -> bool {
    let program = app.join("Contents/MacOS").join(pieces::APP_PROGRAM).display().to_string();
    system::processes().iter().any(|p| p.command == program || p.command.starts_with(&format!("{program} ")))
}

/// Whether the app setup put there is of the build in use; `None` for another one, or when that can't be told.
pub fn is_current(ctx: &Ctx, record: &Record, build: Option<&Build>) -> Option<bool> {
    let to = place(ctx).filter(|to| record.items.contains_key(APP) && is_ours(to))?;
    build.filter(|b| b.has_app()).map(|b| b.same_app(&to))
}

/// The stored build that the app in place came from.
pub fn build_in_place(ctx: &Ctx) -> Option<String> {
    let to = place(ctx).filter(|to| is_ours(to))?;
    let stored = std::fs::read_dir(builds(ctx)).into_iter().flatten().flatten().filter_map(|e| Build::read(&e.path()).ok());
    stored.filter(Build::has_app).find(|b| b.same_app(&to)).map(|b| b.id)
}

/// What the app itself keeps, for an uninstall to name.
pub fn remembers(ctx: &Ctx) -> Vec<Tree> {
    if system::has_app() { made::of_the_app(&ctx.home.join("Library"), IDENTIFIER) } else { Vec::new() }
}

/// The app somewhere else than setup puts it: the person's own.
pub fn of_the_person(ctx: &Ctx, m: &Machine, record: &Record) -> Option<PathBuf> {
    let (path, _) = m.app.as_ref()?;
    (Some(path) != place(ctx).as_ref() || !record.items.contains_key(APP)).then(|| path.clone())
}
