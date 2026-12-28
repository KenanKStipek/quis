//! `quis uninstall`: takes out what quis put in, puts back what was there, and says what it leaves.

use std::path::PathBuf;

use serde_json::{json, Value};

use super::act::{self, Acts};
use super::app;
use super::files;
use super::look::Machine;
use super::made::{self, Tree};
use super::out::{self, Ended, Out};
use super::plan::was_added;
use super::record::Record;
use super::standing::{self, By};
use super::{run, Ctx};
use crate::config::{Config, Overrides};
use crate::team::{store, Folder};

const COMMAND: &str = "quis uninstall";
const FORMAT: u32 = 1;

#[derive(Debug, clap::Args)]
pub struct UninstallArgs {
    /// Agree without being asked.
    #[arg(long, conflicts_with = "plan")]
    pub yes: bool,
    /// Say what would go, and change nothing.
    #[arg(long)]
    pub plan: bool,
    /// Also delete what quis leaves otherwise: your settings, your sign-in to the cloud if there is one, and
    /// what it remembers of what it checked.
    #[arg(long)]
    pub everything: bool,
    /// Print JSON, for a program (with --plan or --yes).
    #[arg(long)]
    pub json: bool,
}

/// Something an uninstall leaves, and how to remove it.
struct Left {
    code: &'static str,
    what: String,
    /// The folders, or single files.
    paths: Vec<PathBuf>,
    /// quis's files in them, by name.
    trees: Vec<Tree>,
}

impl Left {
    fn files(&self) -> Vec<PathBuf> {
        self.trees.iter().flat_map(|t| t.files.clone()).collect()
    }
}

/// Where quis's memory of what it checked lies.
pub fn memory_dir() -> Option<PathBuf> {
    let settings = Config::load(&Overrides::default()).map(|c| c.judgment_memory).unwrap_or_default();
    crate::memory::dir(&settings, &|name| std::env::var(name).ok())
}

/// Whether that folder holds no conversation.
fn nothing_remembered(dir: &std::path::Path) -> bool {
    std::fs::read_dir(dir).is_ok_and(|mut d| d.all(|e| e.is_ok_and(|e| !e.file_name().to_string_lossy().ends_with(".jm"))))
}

/// Its own command knows where its key is.
fn clear_memory(ctx: &Ctx) {
    let mut c = std::process::Command::new(&ctx.exe);
    c.args(["memory", "clear"]);
    let _ = run::run(c, std::time::Duration::from_secs(30));
}

/// Whether the memory was made since setup came, and nothing is in it but its key: it goes with quis.
fn empty_memory(record: &Record) -> bool {
    memory_dir().is_some_and(|d| record.dirs.contains(&d) && nothing_remembered(&d))
}

/// Its counts, and its notes on the sessions where it stands aside. They go with quis: only quis, pi's
/// extension and the app delete them after 30 days, so nothing would any more.
fn counted(ctx: &Ctx) -> Vec<Tree> {
    let env = |name: &str| std::env::var(name).ok();
    let counts = match (env("QUIS_ACTIVITY_DIR"), cfg!(target_os = "macos")) {
        (Some(dir), _) if !dir.is_empty() => PathBuf::from(dir),
        (_, true) => ctx.home.join("Library/Application Support/app.archangelmichael/activity"),
        _ => env("XDG_STATE_HOME").filter(|s| !s.is_empty()).map_or_else(|| ctx.home.join(".local/state"), PathBuf::from).join("quis/activity"),
    };
    let aside = if cfg!(target_os = "macos") { ctx.home.join("Library/Caches/app.archangelmichael/claude-code-aside") } else { ctx.home.join(".cache/quis/claude-code-aside") };
    [made::counts(&counts), made::aside(&aside)].into_iter().filter(|t| !t.files.is_empty()).collect()
}

/// What quis keeps of the person's team.
fn team_files() -> Vec<PathBuf> {
    let Some(folder) = Folder::of_this_user() else { return Vec::new() };
    // What a link leads to stays, and so does what isn't quis's.
    let link = folder.path().is_symlink();
    let files = if link { vec![folder.path().to_path_buf()] } else { store::FILES.iter().map(|name| folder.path().join(name)).collect() };
    files.into_iter().chain([folder.mark()]).filter(|p| p.symlink_metadata().is_ok_and(|m| !m.is_dir())).collect()
}

/// The folder, where this computer is in a team.
fn in_a_team() -> Option<Folder> {
    Folder::of_this_user().filter(|f| f.standing().is_in_a_team())
}

fn left(ctx: &Ctx, record: &Record) -> Vec<Left> {
    let memory = memory_dir().filter(|_| !empty_memory(record)).map(|d| made::memory(&d, None));
    let there = |f: &str| Some(ctx.config.join(f)).filter(|p| p.is_file());
    let settings = ["config.yaml", "credentials", "paused"].into_iter().filter_map(there).map(|p| Tree { dir: p.clone(), files: vec![p] });
    let what = match (there("credentials"), there("config.yaml").or_else(|| there("paused"))) {
        (None, _) => "Your settings",
        (Some(_), None) => "Your sign-in to the cloud",
        (Some(_), Some(_)) => "Your settings and your sign-in to the cloud",
    };
    let all: [(&str, &str, Vec<Tree>); 3] = [
        ("settings", what, settings.collect()),
        ("memory", "What quis remembers of what it checked (fingerprints, never text)", memory.into_iter().collect()),
        ("app", "What the Quis app remembers (your text size, what it asked you)", app::remembers(ctx)),
    ];
    let with = |(code, what, trees): (&'static str, &str, Vec<Tree>)| {
        let trees: Vec<Tree> = trees.into_iter().filter(|t| !t.files.is_empty()).collect();
        (!trees.is_empty()).then(|| Left { code, what: what.into(), paths: trees.iter().map(|t| t.dir.clone()).collect(), trees })
    };
    all.into_iter().filter_map(with).collect()
}

/// The copies of the config that `quis folder` and the app's switch keep: they hold what the person wrote, and
/// nothing of quis's ever deletes them.
fn stays(ctx: &Ctx) -> Vec<Left> {
    let is_copy = |p: &PathBuf| p.file_name().is_some_and(|n| n.to_string_lossy().starts_with("config.yaml.bak-")) && p.is_file();
    let mut files: Vec<PathBuf> = std::fs::read_dir(&ctx.config).into_iter().flatten().flatten().map(|e| e.path()).filter(is_copy).collect();
    files.sort();
    let left = Left { code: "settings_copies", what: "Older copies of your settings".into(), paths: files.clone(), trees: vec![Tree { dir: ctx.config.clone(), files }] };
    Some(left).filter(|l| !l.paths.is_empty()).into_iter().collect()
}

/// What goes: each item with what is said of it.
fn going(ctx: &Ctx, m: &Machine, record: &Record) -> Vec<(String, String, String)> {
    let mut list = Vec::new();
    for s in standing::all(ctx, m, record) {
        let ours = record.items.contains_key(&s.id) || s.by.is_some_and(|b| b != By::Own);
        if ours {
            let text = if was_added(record, &s.id) { "quis goes, and its settings are as they were before." } else { "quis goes. It was there before setup's record, so what it was before is known only in part." };
            list.push((s.id, s.name, text.to_string()));
        }
    }
    // Tools that were removed since: their settings may still name quis.
    for (id, item) in &record.items {
        if !list.iter().any(|(i, ..)| i == id) {
            let (name, text) = match id.as_str() {
                "path" => ("Your terminal".to_string(), "quis's line goes.".to_string()),
                app::APP => ("Quis app".into(), if app::has_older(ctx) { "It goes, and the older one comes back." } else { "It goes." }.into()),
                app::AT_LOGIN => ("Open at login".into(), "The app doesn't open by itself any more.".into()),
                _ => (format!("{id} ({})", ctx.show(&item.folder)), "quis goes.".into()),
            };
            list.push((id.clone(), name, text));
        }
    }
    list
}

pub fn exec(ctx: &Ctx, args: &UninstallArgs) -> i32 {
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
    let items = going(ctx, &m, &record);
    let quis = match (&record.quis, &m.quis.installed) {
        (Some(k), _) if !ctx.may_be_quis(&k.path) => format!("The record names {}, where setup never puts quis: left alone.", ctx.show(&k.path)),
        (Some(k), _) if k.before.is_none() => format!("{} goes.", ctx.show(&k.path)),
        (Some(k), _) if act::was_theirs(&ctx.book(), k) => format!("Your own program named quis comes back to {}.", ctx.show(&k.path)),
        (Some(k), _) => format!("The quis that was at {} before setup comes back.", ctx.show(&k.path)),
        (None, Some((p, _))) if m.quis.not_ours => format!("{} stays: it is your own program named quis.", ctx.show(p)),
        (None, Some((p, _))) => format!("{} stays: setup didn't put it there.", ctx.show(p)),
        (None, None) => "It isn't in place.".into(),
    };
    let left = left(ctx, &record);
    let counted = counted(ctx);
    let (team, leaves_team) = (team_files(), in_a_team().is_some());
    // Everything that would be deleted, by name: an uninstall deletes nothing that isn't here.
    let mut deletes: Vec<PathBuf> = items.iter().flat_map(|(id, ..)| act::deletes(ctx, &m, &record, id)).chain(act::shared_deletes(ctx, &m, &record)).collect();
    deletes.extend(counted.iter().flat_map(|t| t.files.clone()));
    deletes.extend(team.iter().cloned());
    if args.everything || empty_memory(&record) {
        deletes.extend(memory_dir().map(|d| made::memory(&d, None).files).unwrap_or_default());
    }
    if args.everything {
        deletes.extend(left.iter().flat_map(Left::files));
    }
    deletes.sort();
    deletes.dedup();
    if args.plan && json {
        tell!(
            "{}",
            json!({"v": FORMAT, "items": items.iter().map(|(id, name, text)| json!({"id": id, "name": name, "text": text})).collect::<Vec<_>>(), "quis": quis, "deletes": deletes, "counts_go": !counted.is_empty(), "leaves_team": leaves_team, "leaves": left_json(&left), "stays": left_json(&stays(ctx))})
        );
        return super::super::EXIT_ALLOW;
    }
    if !json {
        tell!("quis uninstall:\n");
        items.iter().for_each(|(_, name, text)| tell!("  {name}: {text}"));
        tell!("  quis: {quis}");
        if let Some(app) = app::of_the_person(ctx, &m, &record) {
            tell!("  Quis app: {} stays, since you put it there. To remove it, move it to the Bin.", ctx.show(&app));
        }
        if !counted.is_empty() {
            tell!("  Its counts of what it did: they go. Without quis nothing would delete them after 30 days.");
        }
        if leaves_team {
            tell!("  Your team: this computer leaves it, and the team's guardrails and words go. To follow them again, you join with a new code.");
        }
        tell!("{}", deletes_words(ctx, &deletes, &counted));
        tell!("{}", left_words(ctx, &left, args.everything, false));
        tell!("{}", rows(ctx, "This stays even then, since it holds what you wrote yourself:", &stays(ctx)));
    }
    if args.plan {
        tell!("Nothing was changed.");
        return super::super::EXIT_ALLOW;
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
    go(ctx, args, items)
}

fn left_json(left: &[Left]) -> Vec<Value> {
    left.iter().map(|l| json!({"code": l.code, "text": l.what, "paths": l.paths, "files": l.files()})).collect()
}

/// The files an uninstall deletes, for a person: those of a folder with many together.
fn deletes_words(ctx: &Ctx, deletes: &[PathBuf], counted: &[Tree]) -> String {
    let mut text = "\nIt deletes these files, all made by quis or for it, and a folder only when nothing else is in it:\n".to_string();
    let many = [ctx.data.join("builds"), ctx.data.join("claude-code-plugin"), ctx.data.join("setup")];
    let folder = |p: &PathBuf| {
        let copies = || p.ancestors().find(|a| a.ends_with("plugins/cache/archangel-michael")).map(std::path::Path::to_path_buf);
        // The conversations together, and each key by its name: a file of the person's may be called that too.
        let memory = || memory_dir().filter(|d| p.starts_with(d) && p.to_string_lossy().contains(".jm"));
        many.iter().chain(counted.iter().map(|t| &t.dir)).find(|d| p.starts_with(d)).cloned().or_else(copies).or_else(memory)
    };
    let mut told: Vec<PathBuf> = Vec::new();
    for p in deletes {
        match folder(p) {
            None => text.push_str(&format!("  {}\n", ctx.show(p))),
            Some(dir) if !told.contains(&dir) => {
                let n = deletes.iter().filter(|p| folder(p).as_ref() == Some(&dir)).count();
                text.push_str(&format!("  {} in {}\n", out::count(n, "file"), ctx.show(&dir)));
                told.push(dir);
            }
            Some(_) => {}
        }
    }
    if deletes.is_empty() {
        text = "\nIt deletes no file.\n".into();
    }
    text
}

fn left_words(ctx: &Ctx, left: &[Left], everything: bool, done: bool) -> String {
    let mut text = match (everything, done) {
        (true, false) => format!("\n{}", rows(ctx, "This goes too:", left)),
        (_, true) => format!("\n{}", rows(ctx, "This stays on your computer:", left)),
        (false, false) => format!("\n{}", rows(ctx, "This stays (add --everything to delete it too):", left)),
    };
    if done && !everything && !left.is_empty() {
        text.push_str("To delete it too, remove those files.\n");
    }
    text
}

/// A list of such things under its `title`; nothing for none.
fn rows(ctx: &Ctx, title: &str, left: &[Left]) -> String {
    if left.is_empty() {
        return String::new();
    }
    let mut text = format!("{title}\n");
    for l in left {
        let place = |t: &Tree| if t.files == [t.dir.clone()] { ctx.show(&t.dir) } else { format!("{} in {}", out::count(t.files.len(), "file"), ctx.show(&t.dir)) };
        text.push_str(&format!("  {}: {}\n", l.what, l.trees.iter().map(place).collect::<Vec<_>>().join(", ")));
    }
    text
}

fn go(ctx: &Ctx, args: &UninstallArgs, items: Vec<(String, String, String)>) -> i32 {
    let mut out = Out::new(args.json);
    let book = ctx.book();
    let missing = files::missing_dirs([book.dir()]);
    let _lock = match book.lock() {
        Ok(l) => l,
        Err(why) => return out::fail(COMMAND, args.json, "busy", &why),
    };
    let record = match book.read() {
        Ok(r) => r,
        Err(why) => return out::fail(COMMAND, args.json, "record", &why),
    };
    let mut acts = Acts { ctx, book, record };
    acts.record.dirs.extend(missing);
    run::stop_between_steps();
    let m = Machine::look(ctx, &acts.record);
    acts.sweep(&m);
    out.start(COMMAND, &items.iter().map(|(id, ..)| id.as_str()).collect::<Vec<_>>());
    for (id, name, _) in &items {
        if run::stopped() {
            out.bad = true;
            out.note("stopped", "Stopped. Run quis uninstall again: it goes on from here.");
            return out.end(&[], "");
        }
        out.step(id, name, "remove", "taking quis out");
        let taken = if acts.record.items.contains_key(id) { Ok(()) } else { acts.found(&m, id) };
        match taken.and_then(|()| run::to_its_end(|| acts.take_out(&m, id))) {
            Ok(said) => {
                let gone = if app::is_one(id) { "gone." } else { "quis is out." };
                let text = [vec![gone.to_string()], said].concat().join(" ");
                out.result(id, name, Ended::Removed, "removed", &text, &[]);
            }
            Err(why) => out.result(id, name, Ended::Failed, "remove", &format!("quis is still there: {}", out::sentence(&why)), &[]),
        }
    }
    if out.bad {
        // What is still set up needs quis and its record.
        return out.end(&[], "quis itself stays until everything is out. Run quis uninstall again.");
    }
    // While quis is still there: it tells the team's gate, and where its folder has to be put right first, that is said and it
    // goes on from here.
    if let Some(folder) = in_a_team() {
        out.step("team", "Your team", "remove", "leaving it");
        match super::super::team::leave(&folder) {
            Ok(notes) => {
                let gone = "this computer is in it no more, and its guardrails and words are deleted.".to_string();
                out.result("team", "Your team", Ended::Removed, "removed", &std::iter::once(gone).chain(notes).collect::<Vec<_>>().join(" "), &[]);
            }
            Err(why) => {
                out.result("team", "Your team", Ended::Failed, "remove", &why.reason, &[]);
                return out.end(&[], "quis itself stays until this computer is out of the team. Run quis uninstall again.");
            }
        }
    }
    // The memory goes by quis's own command, which knows its key: before quis does.
    if args.everything {
        out.step("everything", "quis", "remove", "deleting its settings and its memory");
        everything(ctx, &left(ctx, &acts.record));
    }
    if empty_memory(&acts.record) {
        clear_memory(ctx);
    }
    Folder::of_this_user().iter().for_each(Folder::remove);
    match acts.take_out_quis(&m, std::slice::from_ref(&ctx.config)) {
        Ok((mut text, remove)) => {
            let counted = counted(ctx);
            delete(&counted);
            if !counted.is_empty() {
                text.push_str(" Its counts are deleted.");
            }
            // On a line of its own, so that a copy of it works as it is.
            if let Some(command) = remove {
                text.push_str(&format!(" To remove that quis too:\n  {command}"));
            }
            out.result("quis", "quis", Ended::Removed, "removed", &text, &[]);
        }
        Err(why) => {
            out.result("quis", "quis", Ended::Failed, "remove", &out::sentence(&why), &[]);
            return out.end(&[], "");
        }
    }
    let mut left = left(ctx, &acts.record);
    left.extend(stays(ctx));
    if args.json {
        if !left.is_empty() {
            out.leaves(left_json(&left));
        }
        return out.end(&[], "");
    }
    if !left.is_empty() {
        tell!("{}", left_words(ctx, &left, args.everything, true).trim_end());
    }
    out.end(&[], "Close and start again the tools that are running: until then they keep quis, which counts on.")
}

/// Delete what an uninstall leaves otherwise.
fn everything(ctx: &Ctx, left: &[Left]) {
    if left.iter().any(|l| l.code == "memory") {
        clear_memory(ctx);
    }
    delete(left.iter().flat_map(|l| &l.trees));
}

/// Delete the files of these, and the folders they were in when nothing else is.
fn delete<'a>(trees: impl IntoIterator<Item = &'a Tree>) {
    for tree in trees {
        if let Err(why) = tree.remove() {
            tracing::debug!(why, "left");
        }
        // The folders quis keeps them in, when they held nothing else.
        for dir in tree.dir.ancestors().skip(1).take_while(|d| d.file_name().is_some_and(|n| ["quis", "app.archangelmichael"].iter().any(|q| n == *q))) {
            let _ = std::fs::remove_dir(dir);
        }
    }
}
