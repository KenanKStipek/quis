//! The recorder on real folders: what it writes, with which rights, and what it leaves alone when
//! something is in the way. Nothing here may ever fail or delay the caller.
#![cfg(unix)]

use std::fs;
use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use aam_activity::format::{stem, Blocked, Cut, HeldBack, Kind, Place, State, Tool};
use aam_activity::{sums, sys, time, Folder, Lasting, Note, Recorder};

/// A new folder closed to others, as quis's own is.
fn closed() -> tempfile::TempDir {
    let tmp = tempfile::tempdir().unwrap();
    fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o700)).unwrap();
    tmp
}

/// Against hanging only: a recorder that isn't woken sleeps on, up to an hour.
const SOON: Duration = Duration::from_secs(60);

fn until(what: &str, mut done: impl FnMut() -> bool) {
    let started = Instant::now();
    while !done() {
        assert!(started.elapsed() < SOON, "waited for {what}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn mode(path: &Path) -> u32 {
    fs::symlink_metadata(path).unwrap().mode() & 0o7777
}

fn today() -> String {
    time::day(time::now())
}

/// Every path under `dir`, relative.
fn tree(dir: &Path) -> Vec<String> {
    let mut out = Vec::new();
    let mut todo = vec![dir.to_path_buf()];
    while let Some(at) = todo.pop() {
        for entry in fs::read_dir(&at).into_iter().flatten().flatten() {
            let path = entry.path();
            out.push(path.strip_prefix(dir).unwrap().to_string_lossy().into_owned());
            if entry.file_type().unwrap().is_dir() {
                todo.push(path);
            }
        }
    }
    out.sort();
    out
}

fn some_work(r: &Recorder) {
    r.note(1, Tool::ClaudeCode, [
        Note::Judged { n: 3, hosted: 1 },
        Note::Masked { place: Place::Prompt, kind: Kind::Secret, n: 2 },
        Note::Cut { place: Place::ToolResult, kind: Cut::Pattern, n: 1 },
        Note::HeldBack(HeldBack::AttackInText),
    ]);
}

#[test]
fn a_session_from_its_start_to_its_end() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("a/b/activity");
    let folder = Folder::new(&dir);
    let r = Recorder::start(&dir, Tool::ClaudeCode, Lasting::Process).unwrap();
    until("the live file", || folder.live().len() == 1);
    assert_eq!(folder.live()[0].state, State::Protected);
    some_work(&r);
    until("the change", || folder.live()[0].state == State::HeldBack);
    let live = &folder.live()[0];
    assert_eq!((live.masked["SECRET"], live.cut, live.why.as_deref()), (2, 1, Some("attack_in_text")));
    // What isn't added up is there at once.
    let from = time::now() - 3600;
    until("the lines", || folder.events(from, i64::MAX).len() >= 2);
    let (pid, start) = sys::this_process().unwrap();
    let file = dir.join("days").join(today()).join(format!("{}.jsonl", stem(pid, start)));
    for folder in [dir.clone(), dir.join("live"), dir.join("days"), dir.join("days").join(today()), tmp.path().join("a"), tmp.path().join("a/b")] {
        assert_eq!(mode(&folder), 0o700, "{}", folder.display());
    }
    assert_eq!(mode(&file), 0o600);
    assert_eq!(mode(&dir.join("live").join(format!("{}.json", stem(pid, start)))), 0o600);
    r.end(SOON);
    assert!(folder.live().is_empty());
    assert_eq!(fs::read_dir(dir.join("live")).unwrap().count(), 0);
    let all = sums(&folder.events(from, i64::MAX));
    assert_eq!((all.judged, all.judged_hosted, all.masked["SECRET"], all.cut["pattern"]), (3, 1, 2, 1));
    // After its end nothing more comes.
    some_work(&r);
    r.end(SOON);
    drop(r);
    assert_eq!(sums(&folder.events(from, i64::MAX)), all);
}

/// A recorder that sleeps wakes for news, and for its end.
#[test]
fn a_sleeping_recorder_wakes() {
    let tmp = closed();
    let folder = Folder::new(tmp.path());
    let r = Recorder::start(tmp.path(), Tool::Pi, Lasting::Process).unwrap();
    until("the live file", || folder.live().len() == 1);
    std::thread::sleep(Duration::from_millis(400));
    r.note(1, Tool::Pi, [Note::Blocked(Blocked::Attack)]);
    until("the line", || !folder.events(0, i64::MAX).is_empty());
    until("the count", || folder.live()[0].blocked == 1);
    std::thread::sleep(Duration::from_millis(400));
    // Not woken, it leaves the live file where it is.
    r.end(SOON);
    assert!(folder.live().is_empty());
}

/// A live file that can't be replaced says what was true a while ago: it goes, and is tried again.
#[test]
fn a_live_file_that_can_not_be_replaced_goes_and_comes_back() {
    let (pid, start) = sys::this_process().unwrap();
    let name = stem(pid, start);
    type Way<'a> = (&'a str, &'a dyn Fn(&Path), &'a dyn Fn(&Path));
    let set = |dir: &Path, mode| fs::set_permissions(dir, fs::Permissions::from_mode(mode)).unwrap();
    let blocker = |dir: &Path| dir.join(format!("live/{name}.tmp"));
    let ways: [Way; 3] = [
        ("its folder is opened to others", &|dir| set(&dir.join("live"), 0o777), &|dir| set(&dir.join("live"), 0o700)),
        ("the whole folder is", &|dir| set(dir, 0o755), &|dir| set(dir, 0o700)),
        // What a full disk does: the new file can't be made.
        ("the new file can't be made", &|dir| fs::create_dir(blocker(dir)).unwrap(), &|dir| fs::remove_dir(blocker(dir)).unwrap()),
    ];
    for (way, breaks, mends) in ways {
        let tmp = closed();
        let dir = tmp.path().join("activity");
        let folder = Folder::new(&dir);
        let r = Recorder::start(&dir, Tool::Pi, Lasting::Process).unwrap();
        until("the live file", || folder.live().len() == 1);
        breaks(&dir);
        r.note(1, Tool::Pi, [Note::HeldBack(HeldBack::HiddenComment)]);
        until(way, || !dir.join(format!("live/{name}.json")).exists());
        mends(&dir);
        // With nothing new to tell.
        until(way, || folder.live().first().is_some_and(|l| l.state == State::HeldBack));
        r.end(SOON);
        assert!(folder.live().is_empty());
    }
}

/// At most once a second, however much happens.
#[test]
fn the_live_file_is_replaced_at_most_once_a_second() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("activity");
    let r = Recorder::start(&dir, Tool::Pi, Lasting::Process).unwrap();
    until("the live file", || dir.join("live").exists() && fs::read_dir(dir.join("live")).unwrap().count() == 1);
    let path = fs::read_dir(dir.join("live")).unwrap().next().unwrap().unwrap().path();
    let (started, mut seen) = (Instant::now(), std::collections::BTreeSet::new());
    // Long enough for a third; on a busy computer, until there is a second.
    while started.elapsed() < Duration::from_millis(2500) || (seen.len() < 2 && started.elapsed() < Duration::from_secs(20)) {
        r.note(1, Tool::Pi, [Note::Masked { place: Place::Prompt, kind: Kind::Email, n: 1 }]);
        seen.extend(fs::metadata(&path).map(|m| m.ino()).ok());
        std::thread::sleep(Duration::from_millis(5));
    }
    let (files, seconds) = (seen.len() as u64, started.elapsed().as_secs());
    assert!(files >= 2, "it is never replaced");
    assert!(files <= seconds + 2, "{files} files in {seconds} s");
}

/// What is in the way of each folder and file, and nothing written through it.
#[test]
fn nothing_is_written_through_a_link_or_into_an_open_folder() {
    let (pid, start) = sys::this_process().unwrap();
    let stem = stem(pid, start);
    let day = format!("days/{}", today());
    type Setup = Box<dyn Fn(&Path, &Path)>;
    let link = |at: String| -> Setup {
        Box::new(move |dir: &Path, outside: &Path| {
            let at = dir.join(&at);
            private(at.parent().unwrap(), dir);
            symlink(outside, at).unwrap();
        })
    };
    let open_folder = |at: &'static str| -> Setup {
        Box::new(move |dir: &Path, _: &Path| {
            private(&dir.join(at), dir);
            fs::set_permissions(dir.join(at), fs::Permissions::from_mode(0o750)).unwrap();
        })
    };
    fn private_file(at: &Path) {
        fs::write(at, "").unwrap();
        fs::set_permissions(at, fs::Permissions::from_mode(0o600)).unwrap();
    }
    fn private(at: &Path, dir: &Path) {
        fs::create_dir_all(at).unwrap();
        for d in at.ancestors().take_while(|d| d.starts_with(dir)) {
            fs::set_permissions(d, fs::Permissions::from_mode(0o700)).unwrap();
        }
    }
    let cases: Vec<(&str, Setup, bool, bool)> = vec![
        // What is in the way; whether lines, and whether the live file, are still written.
        ("the folder is a link", Box::new(|dir: &Path, outside: &Path| symlink(outside, dir).unwrap()), false, false),
        ("days is a link", link("days".into()), false, true),
        ("the day is a link", link(day.clone()), false, true),
        ("live is a link", link("live".into()), true, false),
        ("the folder is open to a group", open_folder(""), false, false),
        ("days is open to a group", open_folder("days"), false, true),
        ("live is open to a group", open_folder("live"), true, false),
        ("the folder is a file", Box::new(|dir: &Path, _: &Path| fs::write(dir, "x").unwrap()), false, false),
        ("days is a file", Box::new(|dir: &Path, _: &Path| { private(dir, dir); fs::write(dir.join("days"), "x").unwrap() }), false, true),
        ("the lines file is a link", { let s = stem.clone(); let day = day.clone(); Box::new(move |dir: &Path, outside: &Path| {
            private(&dir.join(&day), dir);
            private_file(&outside.join("f"));
            symlink(outside.join("f"), dir.join(&day).join(format!("{s}.jsonl"))).unwrap();
        }) }, false, true),
        ("the lines file has another name too", { let s = stem.clone(); let day = day.clone(); Box::new(move |dir: &Path, outside: &Path| {
            private(&dir.join(&day), dir);
            private_file(&outside.join("f"));
            fs::hard_link(outside.join("f"), dir.join(&day).join(format!("{s}.jsonl"))).unwrap();
        }) }, false, true),
        ("the lines file is open to a group", { let s = stem.clone(); let day = day.clone(); Box::new(move |dir: &Path, _: &Path| {
            private(&dir.join(&day), dir);
            let f = dir.join(&day).join(format!("{s}.jsonl"));
            fs::write(&f, "").unwrap();
            fs::set_permissions(&f, fs::Permissions::from_mode(0o640)).unwrap();
        }) }, false, true),
        ("the lines file is a pipe", { let s = stem.clone(); let day = day.clone(); Box::new(move |dir: &Path, _: &Path| {
            private(&dir.join(&day), dir);
            assert!(Command::new("/usr/bin/mkfifo").args(["-m", "600"]).arg(dir.join(&day).join(format!("{s}.jsonl"))).status().unwrap().success());
        }) }, false, true),
        ("the live file is a link", { let s = stem.clone(); Box::new(move |dir: &Path, outside: &Path| {
            private(&dir.join("live"), dir);
            private_file(&outside.join("f"));
            // Replaced, not followed.
            symlink(outside.join("f"), dir.join("live").join(format!("{s}.json"))).unwrap();
        }) }, true, true),
        ("the live file's first name is a link", { let s = stem.clone(); Box::new(move |dir: &Path, outside: &Path| {
            private(&dir.join("live"), dir);
            private_file(&outside.join("f"));
            symlink(outside.join("f"), dir.join("live").join(format!("{s}.tmp"))).unwrap();
        }) }, true, true),
        ("the home is read-only", Box::new(|dir: &Path, _: &Path| {
            fs::set_permissions(dir.parent().unwrap(), fs::Permissions::from_mode(0o500)).unwrap();
        }), false, false),
    ];
    for (name, setup, lines, live) in cases {
        let tmp = tempfile::tempdir().unwrap();
        let (dir, outside) = (tmp.path().join("home/activity"), tmp.path().join("outside"));
        fs::create_dir(tmp.path().join("home")).unwrap();
        fs::create_dir(&outside).unwrap();
        fs::set_permissions(&outside, fs::Permissions::from_mode(0o700)).unwrap();
        setup(&dir, &outside);
        let r = Recorder::start(&dir, Tool::ClaudeCode, Lasting::Process).unwrap();
        some_work(&r);
        let file = dir.join(&day).join(format!("{stem}.jsonl"));
        let is_live = || fs::symlink_metadata(dir.join(format!("live/{stem}.json"))).is_ok_and(|m| m.is_file() && m.len() > 0);
        if live {
            until(name, is_live);
        }
        std::thread::sleep(Duration::from_millis(50));
        let pipe = fs::symlink_metadata(&file).is_ok_and(|m| std::os::unix::fs::FileTypeExt::is_fifo(&m.file_type()));
        let reader = pipe.then(|| {
            use std::os::unix::fs::OpenOptionsExt;
            fs::OpenOptions::new().read(true).custom_flags(libc::O_NONBLOCK).open(&file).unwrap()
        });
        r.note(1, Tool::ClaudeCode, [Note::Blocked(Blocked::Attack)]);
        r.end(SOON);
        if let Some(mut reader) = reader {
            let mut got = [0u8; 1];
            assert_eq!(std::io::Read::read(&mut reader, &mut got).unwrap_or(0), 0, "{name}: nothing goes into it");
        }
        let wrote = fs::symlink_metadata(&file).is_ok_and(|m| m.is_file()) && fs::metadata(&file).is_ok_and(|m| m.len() > 0);
        assert_eq!(wrote, lines, "{name}: lines");
        if !live {
            assert!(!is_live(), "{name}: live");
        }
        // Nothing outside changed.
        for path in tree(&outside) {
            assert_eq!(fs::metadata(outside.join(&path)).unwrap().len(), 0, "{name}: {path}");
        }
        assert!(tree(&outside).len() <= 1, "{name}: {:?}", tree(&outside));
        fs::set_permissions(tmp.path().join("home"), fs::Permissions::from_mode(0o700)).unwrap();
    }
}

/// Time Machine leaves the folder out, one that was there before too: what `tmutil addexclusion` writes.
#[cfg(target_os = "macos")]
#[test]
fn the_folder_is_marked_as_not_to_be_backed_up() {
    let tmp = closed();
    let there = tmp.path().join("there");
    fs::create_dir(&there).unwrap();
    fs::set_permissions(&there, fs::Permissions::from_mode(0o700)).unwrap();
    for dir in [tmp.path().join("new"), there] {
        let r = Recorder::start(&dir, Tool::Pi, Lasting::Process).unwrap();
        r.note(1, Tool::Pi, [Note::Blocked(Blocked::Attack)]);
        r.end(SOON);
        let mark = Command::new("/usr/bin/xattr").args(["-px", "com.apple.metadata:com_apple_backup_excludeItem"]).arg(&dir).output().unwrap();
        let hex: String = String::from_utf8(mark.stdout).unwrap().split_whitespace().collect();
        assert_eq!(hex, "62706C69737430305F1011636F6D2E6170706C652E6261636B75706408000000000000010100000000000000010000000000000000000000000000001C", "{}", dir.display());
    }
}

/// quis's own folder, which holds the counts' one, may be no link either, nor another's to write to.
#[test]
fn nothing_is_written_through_a_link_to_quiss_own_folder() {
    let set = |dir: &Path, mode| fs::set_permissions(dir, fs::Permissions::from_mode(mode)).unwrap();
    for own in ["app.archangelmichael", "quis"] {
        for (way, want) in [("a link", false), ("a link to nothing", false), ("open to others", false), ("read by others", true), ("not there", true)] {
            let tmp = closed();
            let (own, outside) = (tmp.path().join("state").join(own), tmp.path().join("outside"));
            fs::create_dir(tmp.path().join("state")).unwrap();
            // Counts from before, to see that nothing is deleted through the link either.
            let old = outside.join("activity/days/2020-01-01");
            match way {
                "a link" => {
                    fs::create_dir_all(&old).unwrap();
                    for dir in [outside.join("activity"), outside.join("activity/days"), old.clone()] {
                        set(&dir, 0o700);
                    }
                    symlink(&outside, &own).unwrap();
                }
                "a link to nothing" => symlink(&outside, &own).unwrap(),
                "open to others" | "read by others" => {
                    fs::create_dir(&own).unwrap();
                    set(&own, if way == "open to others" { 0o777 } else { 0o755 });
                }
                _ => {}
            }
            let dir = own.join("activity");
            let r = Recorder::start(&dir, Tool::Pi, Lasting::Process).unwrap();
            r.note(1, Tool::Pi, [Note::Blocked(Blocked::Attack)]);
            r.end(SOON);
            sys::Files::new(&dir).forget();
            aam_activity::record::once(&dir, (7, 100), Tool::Pi, [Note::Blocked(Blocked::Attack)]);
            assert_eq!(!Folder::new(&dir).events(0, i64::MAX).is_empty(), want, "{way}");
            if way == "a link" {
                assert_eq!(tree(&outside), ["activity", "activity/days", "activity/days/2020-01-01"]);
            }
            assert_eq!(outside.exists(), way == "a link", "{way}");
        }
    }
}

/// A line that a full disk or a crash cut short costs itself, not the next one.
#[test]
fn a_line_cut_short_does_not_take_the_next_one_with_it() {
    let tmp = closed();
    let (pid, start) = sys::this_process().unwrap();
    let r = Recorder::start(tmp.path(), Tool::Pi, Lasting::Process).unwrap();
    r.note(1, Tool::Pi, [Note::Blocked(Blocked::Attack)]);
    r.end(SOON);
    let file = tmp.path().join("days").join(today()).join(format!("{}.jsonl", stem(pid, start)));
    let whole = fs::read_to_string(&file).unwrap();
    fs::write(&file, &whole[..whole.len() - 20]).unwrap();
    aam_activity::record::once(tmp.path(), (pid, start), Tool::Pi, [Note::Blocked(Blocked::Attack)]);
    aam_activity::record::once(tmp.path(), (pid, start), Tool::Pi, [Note::Blocked(Blocked::Attack)]);
    assert_eq!(Folder::new(tmp.path()).events(0, i64::MAX).len(), 2);
}

#[test]
fn old_days_and_the_files_of_ended_processes_go() {
    let tmp = closed();
    let dir = tmp.path();
    let day = |ago: i64| time::day(time::now() - ago * time::DAY);
    let old = [day(30), day(31), day(400), "1970-01-01".to_string(), day(-5)];
    let kept = [day(29), day(1), "notes".to_string(), "2026-02-30".to_string()];
    for name in old.iter().chain(&kept) {
        fs::create_dir_all(dir.join("days").join(name)).unwrap();
        fs::write(dir.join("days").join(name).join("1-1.jsonl"), "{}\n").unwrap();
    }
    fs::create_dir(dir.join("elsewhere")).unwrap();
    fs::write(dir.join("elsewhere/mine"), "mine").unwrap();
    symlink(dir.join("elsewhere"), dir.join("days").join(day(60))).unwrap();
    fs::create_dir(dir.join("live")).unwrap();
    let mut child = Command::new("/bin/sleep").arg("60").spawn().unwrap();
    let began = sys::started(child.id()).unwrap();
    for name in ["1-1.json", "1-1.tmp", "99999999-5.json", "readme.json", &format!("{}.json", stem(child.id(), began)), &format!("{}.json", stem(child.id(), began - 100))] {
        fs::write(dir.join("live").join(name), "{}").unwrap();
    }
    for d in ["", "days", "live"] {
        fs::set_permissions(dir.join(d), fs::Permissions::from_mode(0o700)).unwrap();
    }
    let r = Recorder::start(dir, Tool::Pi, Lasting::Process).unwrap();
    until("the sweep", || !dir.join("days").join(day(31)).exists() && !dir.join("live/1-1.json").exists());
    r.end(SOON);
    child.kill().unwrap();
    child.wait().unwrap();
    let mut days: Vec<String> = fs::read_dir(dir.join("days")).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
    days.sort();
    let mut want = kept.to_vec();
    want.sort();
    assert_eq!(days, want);
    assert_eq!(fs::read_to_string(dir.join("elsewhere/mine")).unwrap(), "mine");
    let mut live: Vec<String> = fs::read_dir(dir.join("live")).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
    live.sort();
    let mut want = vec![format!("{}.json", stem(child.id(), began)), "readme.json".into()];
    want.sort();
    assert_eq!(live, want);
}

/// Opened to others by something else: nothing is written there any more, and what is over still goes.
#[test]
fn what_is_over_goes_also_from_a_folder_that_was_opened_to_others() {
    let day = |ago: i64| time::day(time::now() - ago * time::DAY);
    for at in ["", "days", "live", "old"] {
        for rights in [0o755, 0o750, 0o777] {
            let (tmp, outside) = (closed(), closed());
            let dir = tmp.path();
            let old = dir.join("days").join(day(31));
            fs::create_dir_all(old.join("within")).unwrap();
            fs::create_dir_all(dir.join("days").join(day(29))).unwrap();
            fs::create_dir(dir.join("live")).unwrap();
            for f in [old.join("1-1.jsonl"), old.join("within/x"), dir.join("live/1-1.json"), outside.path().join("mine")] {
                fs::write(f, "x").unwrap();
            }
            for (i, at) in [dir.join("days").join(day(60)), old.join("link"), old.join("within/link")].iter().enumerate() {
                symlink(if i == 1 { outside.path().join("mine") } else { outside.path().into() }, at).unwrap();
            }
            let open = if at == "old" { old.clone() } else { dir.join(at) };
            fs::set_permissions(open, fs::Permissions::from_mode(rights)).unwrap();
            sys::Files::new(dir).sweep(time::now());
            assert_eq!(tree(dir), ["days".to_string(), format!("days/{}", day(29)), "live".into()], "{at} {rights:o}");
            assert_eq!(fs::read_to_string(outside.path().join("mine")).unwrap(), "x");
            assert_eq!(sys::Files::new(dir).clear(), (1, true), "{at} {rights:o}");
        }
    }
    // A link in the place of a folder is none of ours, whatever it leads to.
    for at in ["days", "live"] {
        let (tmp, outside) = (closed(), closed());
        fs::create_dir(outside.path().join(day(31))).unwrap();
        fs::write(outside.path().join("1-1.json"), "x").unwrap();
        symlink(outside.path(), tmp.path().join(at)).unwrap();
        sys::Files::new(tmp.path()).sweep(time::now());
        assert_eq!(tree(outside.path()).len(), 2, "{at}");
    }
}

#[test]
fn clear_deletes_every_day_and_nothing_else() {
    let tmp = closed();
    let r = Recorder::start(tmp.path(), Tool::Pi, Lasting::Process).unwrap();
    some_work(&r);
    let folder = Folder::new(tmp.path());
    until("the lines", || folder.events(0, i64::MAX).len() >= 2 && folder.live().len() == 1);
    fs::create_dir(tmp.path().join("days/mine")).unwrap();
    fs::write(tmp.path().join("other"), "x").unwrap();
    assert_eq!(sys::Files::new(tmp.path()).clear(), (1, true));
    assert!(folder.events(0, i64::MAX).is_empty());
    // A running session still says that it is protected.
    assert_eq!(folder.live().len(), 1);
    assert_eq!(tree(tmp.path()).iter().filter(|p| !p.starts_with("live/")).collect::<Vec<_>>(), ["days", "days/mine", "live", "other"]);
    // And records on.
    r.note(1, Tool::Pi, [Note::Blocked(Blocked::Attack)]);
    r.end(SOON);
    assert!(!folder.events(0, i64::MAX).is_empty());
}

/// This test binary again, as a session of its own that is told when to go.
#[test]
fn child_session() {
    let Some(dir) = std::env::var_os("ACTIVITY_CHILD").map(PathBuf::from) else { return };
    let r = Recorder::start(&dir, Tool::ClaudeCode, Lasting::Process).unwrap();
    for _ in 0..20 {
        some_work(&r);
        r.note(2, Tool::ClaudeCode, [Note::Blocked(Blocked::Attack)]);
        std::thread::sleep(Duration::from_millis(5));
    }
    if std::env::var_os("ACTIVITY_CHILD_STAYS").is_some() {
        std::thread::sleep(Duration::from_secs(60));
    }
    r.end(SOON);
}

fn child(dir: &Path, stays: bool) -> std::process::Child {
    let mut command = Command::new(std::env::current_exe().unwrap());
    command.args(["--exact", "child_session"]).env("ACTIVITY_CHILD", dir).stdout(Stdio::null()).stderr(Stdio::null());
    if stays {
        command.env("ACTIVITY_CHILD_STAYS", "1");
    }
    command.spawn().unwrap()
}

#[test]
fn a_session_that_is_killed_is_gone_at_once_and_its_file_with_the_next_start() {
    let tmp = closed();
    let folder = Folder::new(tmp.path());
    let mut killed = child(tmp.path(), true);
    until("the killed session's counts", || folder.live().first().is_some_and(|l| l.blocked == 20));
    until("its lines", || folder.events(0, i64::MAX).iter().filter(|e| e.why.as_deref() == Some("attack")).count() == 20);
    killed.kill().unwrap();
    killed.wait().unwrap();
    assert!(folder.live().is_empty(), "the reader takes no ended process for a session");
    assert_eq!(fs::read_dir(tmp.path().join("live")).unwrap().count(), 1);
    let mut next = child(tmp.path(), true);
    until("the sweep", || {
        let left = fs::read_dir(tmp.path().join("live")).unwrap().count();
        left == 1 && folder.live().len() == 1
    });
    next.kill().unwrap();
    next.wait().unwrap();
}

#[test]
fn fifty_sessions_at_once() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("activity");
    let children: Vec<_> = (0..50).map(|_| child(&dir, false)).collect();
    for mut c in children {
        assert!(c.wait().unwrap().success());
    }
    let events = Folder::new(&dir).events(0, i64::MAX);
    let all = sums(&events);
    assert_eq!((all.judged, all.masked["SECRET"], all.cut["pattern"], all.blocked["attack"]), (3000, 2000, 1000, 1000));
    assert_eq!(fs::read_dir(dir.join("live")).unwrap().count(), 0);
}

/// Hooks of one session write into one file at once.
#[test]
fn many_hooks_write_into_one_file() {
    let tmp = closed();
    let dir = tmp.path();
    std::thread::scope(|s| {
        for _ in 0..16 {
            s.spawn(|| {
                for _ in 0..25 {
                    aam_activity::record::once(dir, (7, 100), Tool::ClaudeCode, [Note::Judged { n: 1, hosted: 0 }, Note::Blocked(Blocked::Attack)]);
                }
            });
        }
    });
    let all = sums(&Folder::new(dir).events(0, i64::MAX));
    assert_eq!((all.judged, all.blocked["attack"]), (400, 400));
    assert_eq!(fs::read_dir(dir.join("days").join(today())).unwrap().count(), 1);
}
