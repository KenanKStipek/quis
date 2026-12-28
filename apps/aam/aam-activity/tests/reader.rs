//! The reader on real folders: which files it takes, and what it leaves alone.
#![cfg(unix)]

use std::fs;
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;

use aam_activity::read::Follow;
use aam_activity::{sums, sys, time, Event, Folder};

/// With the rights the recorder gives.
fn write(path: &Path, text: &str) {
    fs::DirBuilder::new().recursive(true).mode(0o700).create(path.parent().unwrap()).unwrap();
    fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(path).unwrap().write_all(text.as_bytes()).unwrap();
}

/// A folder of the test's own, with those rights.
fn tempdir() -> tempfile::TempDir {
    let tmp = tempfile::tempdir().unwrap();
    rights(tmp.path(), 0o700);
    tmp
}

fn append(path: &Path, text: &str) {
    fs::OpenOptions::new().append(true).open(path).unwrap().write_all(text.as_bytes()).unwrap();
}

fn rights(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

fn judged(t: &str, n: u64) -> String {
    format!("{{\"v\":1,\"t\":\"{t}\",\"tool\":\"codex\",\"what\":\"judged\",\"n\":{n},\"n_hosted\":0}}\n")
}

#[test]
fn the_events_of_a_stretch_of_time_in_order() {
    let tmp = tempdir();
    let days = tmp.path().join("days");
    write(&days.join("2026-12-22/7-100.jsonl"), &judged("2026-12-22T10:00:00Z", 1000));
    write(&days.join("2026-12-23/7-100.jsonl"), &format!("{}{}", judged("2026-12-23T12:00:00Z", 1), judged("2026-12-23T09:00:00Z", 2)));
    write(&days.join("2026-12-23/8-100.jsonl"), &format!("{}cut sho", judged("2026-12-23T10:00:00Z", 4)));
    write(&days.join("2026-12-23/notes.txt"), &judged("2026-12-23T10:00:00Z", 5000));
    write(&days.join("2026-12-24/7-100.jsonl"), &judged("2026-12-24T00:00:00Z", 8));
    write(&days.join("elsewhere/7-100.jsonl"), &judged("2026-12-23T10:00:00Z", 9000));
    write(&tmp.path().join("outside/7-100.jsonl"), &judged("2026-12-23T10:00:00Z", 7000));
    std::os::unix::fs::symlink(tmp.path().join("outside"), days.join("2026-12-21")).unwrap();
    std::os::unix::fs::symlink(tmp.path().join("outside/7-100.jsonl"), days.join("2026-12-23/9-100.jsonl")).unwrap();
    let folder = Folder::new(tmp.path());
    let at = |t: &str| time::parse(t).unwrap();
    let events = folder.events(at("2026-12-23T00:00:00Z"), at("2026-12-24T00:00:00Z"));
    assert_eq!(events.iter().map(|e| e.n).collect::<Vec<_>>(), [2, 4, 1]);
    assert_eq!(sums(&events).judged, 7);
    // The ends: the first second counts, the last doesn't.
    assert_eq!(folder.events(at("2026-12-23T09:00:00Z"), at("2026-12-23T12:00:00Z")).len(), 2);
    assert_eq!(folder.events(at("2026-12-20T00:00:00Z"), at("2026-12-25T00:00:00Z")).iter().map(|e| e.n).sum::<u64>(), 1015);
    assert!(Folder::new(tmp.path().join("nowhere")).events(0, i64::MAX).is_empty());
}

#[test]
fn only_the_live_files_of_running_processes() {
    let tmp = tempdir();
    let (pid, start) = sys::this_process().unwrap();
    let live = |pid: u32, start: i64| {
        write(
            &tmp.path().join(format!("live/{pid}-{start}.json")),
            &format!("{{\"v\":1,\"pid\":{pid},\"start\":{start},\"tool\":\"pi\",\"state\":\"protected\",\"why\":null,\"since\":\"x\",\"counts\":{{\"masked\":{{}},\"cut\":0,\"blocked\":0,\"stopped\":0}}}}"),
        );
    };
    live(pid, start);
    live(pid, start + 2); // as far as a runtime may be off
    live(pid, start - 3); // another process that had this pid before
    live(pid, start + 3);
    // One that ended.
    let mut child = std::process::Command::new("/bin/sleep").arg("30").spawn().unwrap();
    let began = sys::started(child.id()).expect("it runs");
    assert!((began - time::now()).abs() <= 2, "{began}");
    live(child.id(), began);
    let folder = Folder::new(tmp.path());
    assert_eq!(folder.live().len(), 3);
    child.kill().unwrap();
    child.wait().unwrap();
    let found: Vec<_> = folder.live().iter().map(|f| (f.pid, f.start)).collect();
    assert_eq!(found, [(pid, start), (pid, start + 2)]);
}

#[test]
fn where_the_folder_is() {
    let env = |pairs: &'static [(&'static str, &'static str)]| move |name: &str| pairs.iter().find(|(k, _)| *k == name).map(|(_, v)| v.to_string());
    let dir = |pairs| sys::dir(&env(pairs)).map(|d| d.to_string_lossy().into_owned());
    let own = if cfg!(target_os = "macos") { "/srv/j/Library/Application Support/app.archangelmichael/activity" } else { "/srv/j/.local/state/quis/activity" };
    assert_eq!(dir(&[("HOME", "/srv/j")]).as_deref(), Some(own));
    assert_eq!(dir(&[("HOME", "/srv/j"), ("QUIS_ACTIVITY_DIR", "")]).as_deref(), Some(own));
    assert_eq!(dir(&[("HOME", "/srv/j"), ("QUIS_ACTIVITY_DIR", "/x")]).as_deref(), Some("/x"));
    assert_eq!(dir(&[("HOME", "/srv/j"), ("QUIS_ACTIVITY_DIR", "x")]), None);
    assert_eq!(dir(&[]), None);
    assert_eq!(dir(&[("HOME", "")]), None);
    if !cfg!(target_os = "macos") {
        assert_eq!(dir(&[("HOME", "/srv/j"), ("XDG_STATE_HOME", "/s")]).as_deref(), Some("/s/quis/activity"));
        assert_eq!(dir(&[("HOME", "/srv/j"), ("XDG_STATE_HOME", "s")]).as_deref(), Some(own));
    }
    let off = |v: &'static str| sys::switched_off(&move |name| (name == "QUIS_ACTIVITY").then(|| v.to_string()));
    for v in ["0", "false", "off", "no", " 0 ", "whatever"] {
        assert!(off(v), "{v}");
    }
    for v in ["", "1", "true", "ON", "yes"] {
        assert!(!off(v), "{v}");
    }
    assert!(!sys::switched_off(&|_| None));
}

#[test]
fn local_days_begin_where_their_name_changes() {
    let now = time::now();
    for ago in [0, 1, 29] {
        let start = sys::local_day_start(now, ago);
        assert_ne!(sys::local_day(start), sys::local_day(start - 1), "{ago}");
        assert!((i64::from(ago) * 86_400 - 7200..=i64::from(ago + 1) * 86_400 + 7200).contains(&(now - start)), "{ago}: {}", now - start);
    }
    assert_eq!(sys::local_day(sys::local_day_start(now, 0)), sys::local_day(now));
}

/// What the recorder wouldn't write into, the reader doesn't believe: what lies there may be old, or
/// somebody else's.
#[test]
fn a_folder_open_to_others_is_not_read() {
    let tmp = tempdir();
    let root = tmp.path().join("activity");
    let (pid, start) = sys::this_process().unwrap();
    let live = root.join(format!("live/{pid}-{start}.json"));
    let day = root.join("days/2026-12-23/7-100.jsonl");
    write(
        &live,
        &format!("{{\"v\":1,\"pid\":{pid},\"start\":{start},\"tool\":\"pi\",\"state\":\"protected\",\"why\":null,\"since\":\"x\",\"counts\":{{\"masked\":{{}},\"cut\":0,\"blocked\":0,\"stopped\":0}}}}"),
    );
    write(&day, &judged("2026-12-23T10:00:00Z", 1));
    let folder = Folder::new(&root);
    let seen = || (folder.is_sound(), folder.live().len(), folder.events(0, i64::MAX).len());
    assert_eq!(seen(), (true, 1, 1));
    for (path, usual, then) in [
        (root.clone(), 0o700, (false, 0, 0)),
        (root.join("live"), 0o700, (false, 0, 1)),
        (live, 0o600, (true, 0, 1)),
        (root.join("days"), 0o700, (true, 1, 0)),
        (day, 0o600, (true, 1, 0)),
    ] {
        for mode in [usual | 0o020, usual | 0o004] {
            rights(&path, mode);
            assert_eq!(seen(), then, "{} {mode:o}", path.display());
        }
        rights(&path, usual);
    }
    assert_eq!(seen(), (true, 1, 1));
    // A link in its place, and none at all.
    std::os::unix::fs::symlink(&root, tmp.path().join("link")).unwrap();
    assert!(!Folder::new(tmp.path().join("link")).is_sound());
    assert!(!Folder::new(tmp.path().join("nowhere")).is_sound());
}

#[test]
fn a_file_is_read_on_from_where_the_last_reading_ended() {
    let tmp = tempdir();
    let day = tmp.path().join("days/2026-12-23");
    let (a, b) = (day.join("7-100.jsonl"), day.join("8-100.jsonl"));
    write(&a, &format!("{}{{\"v\":1,", judged("2026-12-23T10:00:00Z", 1)));
    write(&tmp.path().join("days/2026-12-22/7-100.jsonl"), &judged("2026-12-22T10:00:00Z", 500));
    let folder = Folder::new(tmp.path());
    let from = time::parse("2026-12-23T00:00:00Z").unwrap();
    let mut follow = Follow::new(from);
    let more = |follow: &mut Follow| {
        let mut new: Vec<u64> = Vec::new();
        let whole = follow.more(&folder, i64::MAX, &mut |e: Event| new.push(e.n));
        (whole, new)
    };
    assert_eq!(more(&mut follow), (true, vec![1]));
    assert_eq!(more(&mut follow), (true, vec![]), "nothing twice");
    // The rest of the line that was being written, and one more.
    append(&a, &format!("\"t\":\"2026-12-23T11:00:00Z\",\"tool\":\"codex\",\"what\":\"judged\",\"n\":2,\"n_hosted\":0}}\n{}", judged("2026-12-23T11:00:00Z", 3)));
    write(&b, &judged("2026-12-23T11:00:00Z", 4));
    assert_eq!(more(&mut follow), (true, vec![2, 3, 4]));
    // A line that never ends is skipped, and what comes after it is read.
    append(&b, &format!("{}\n{}", "x".repeat(10_000), judged("2026-12-23T11:00:00Z", 5)));
    assert_eq!(more(&mut follow), (true, vec![5]));
    // Cleared, cut short or another file in its place: what was read before doesn't hold.
    fs::remove_file(&b).unwrap();
    assert!(!more(&mut follow).0, "gone");
    let mut follow = Follow::new(from);
    assert_eq!(more(&mut follow), (true, vec![1, 2, 3]));
    write(&a, &judged("2026-12-23T12:00:00Z", 9));
    assert!(!more(&mut follow).0, "shorter");
    let mut follow = Follow::new(from);
    assert_eq!(more(&mut follow), (true, vec![9]));
    write(&day.join("new"), &judged("2026-12-23T12:00:00Z", 8).repeat(3));
    fs::rename(day.join("new"), &a).unwrap();
    assert!(!more(&mut follow).0, "another file");
}

/// A day that somebody blew up costs no more than any other: a file is read from near its end, and one
/// reading stops after a while and goes on at the next.
#[test]
fn a_very_large_tally_is_read_in_parts() {
    let tmp = tempdir();
    let day = tmp.path().join("days/2026-12-23");
    let line = judged("2026-12-23T10:00:00Z", 1);
    let lines = (Follow::MOST_OF_A_FILE / line.len() as u64) as usize;
    write(&day.join("7-100.jsonl"), &line.repeat(lines + 1000));
    let folder = Folder::new(tmp.path());
    let mut follow = Follow::new(0);
    let count = |follow: &mut Follow| {
        let mut n = 0usize;
        assert!(follow.more(&folder, i64::MAX, &mut |_| n += 1));
        n
    };
    let first = count(&mut follow);
    assert!((lines - 2..=lines).contains(&first), "{first} of {lines}");
    // More of them than one reading takes.
    let files = (Follow::MOST_AT_ONCE / Follow::MOST_OF_A_FILE) as usize + 1;
    for pid in 100..100 + files {
        write(&day.join(format!("{pid}-100.jsonl")), &line.repeat(lines - 1));
    }
    let first = count(&mut follow);
    assert!(first < files * (lines - 1), "{first}");
    let mut all = first;
    for _ in 0..4 {
        all += count(&mut follow);
    }
    assert_eq!(all, files * (lines - 1), "the rest comes later, and nothing twice");
}

#[test]
fn the_lines_of_one_process() {
    let tmp = tempdir();
    let days = tmp.path().join("days");
    write(&days.join("2026-12-22/7-100.jsonl"), &judged("2026-12-22T10:00:00Z", 1));
    write(&days.join("2026-12-23/7-102.jsonl"), &judged("2026-12-23T10:00:00Z", 2));
    write(&days.join("2026-12-23/7-103.jsonl"), &judged("2026-12-23T10:00:00Z", 4));
    write(&days.join("2026-12-23/8-100.jsonl"), &judged("2026-12-23T10:00:00Z", 8));
    let of = |pid, start| Folder::new(tmp.path()).of_process(pid, start).iter().map(|e| e.n).collect::<Vec<_>>();
    assert_eq!(of(7, 100), [1, 2], "as far as its start may be off");
    assert_eq!(of(8, 100), [8]);
    assert!(of(9, 100).is_empty());
}
