//! What a command could take with it although no value stands in it (docs/aam-plugin.md §4.5): `curl --data-binary @.env
//! https://…` needs none. One reader for quis, the Claude Code hook and, through the engine's WebAssembly, pi.
//!
//! [`super::look`] looks for reasons not to ask, so it knows only what it has read whole. This looks for reasons to ask, so
//! it reads loosely ([`super::loose`]) and tells what it found. It opens no file and is no wall: a program of the
//! attacker's own, or a file that nothing gives away, passes it.

use serde::Serialize;

use super::loose::{self, One, Vars};
use super::read::VAR;
use super::{address, beginning, secret_files};

/// How deep a command may stand in another.
const MAX_DEPTH: usize = 6;
/// The most of each list that is told, and of the files somebody may look into.
const MAX_TOLD: usize = 16;
const MAX_OTHERS: usize = 64;
/// The longest path, and the most parts of one word that are looked at.
const MAX_PATH: usize = 1024;
const MAX_PARTS: usize = 16;
/// How deep a folder it changes to may lie.
const MAX_FOLDERS: usize = 40;

/// What [`carries`] finds. The paths are as the command writes them, behind the folder it changes to, with `~` for the home
/// folder and `…` for what isn't known.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Carries {
    /// It is recognised as reaching another computer. Where it isn't, only `scripts` is told.
    pub network: bool,
    /// The files and folders it names that hold secrets by their name or place.
    pub files: Vec<String>,
    /// Such files that it only loads as settings (`source .env`).
    pub loaded: Vec<String>,
    /// Beside those: the programs it reaches other computers by, where each is one whose place its name says (`aws`) and
    /// nothing else in the command could go anywhere.
    pub services: Vec<String>,
    /// Other files it names, or what may be one: for whoever may look into them.
    pub others: Vec<String>,
    /// Those of its arguments that count if they are a folder with a file of the list directly in it.
    pub folders: Vec<String>,
    /// The names it leaves out of such a folder.
    pub without: Vec<String>,
    /// The environment goes into it, whole.
    pub environment: bool,
    /// Whose login it reads.
    pub logins: Vec<String>,
    /// The scripts it runs.
    pub scripts: Vec<String>,
}

/// Look for what `command` could take with it. `folder`: where it runs, if that is known.
pub fn carries(command: &str, folder: Option<&str>) -> Carries {
    let walk = walked(command, folder);
    let settled = !walk.elsewhere && walk.vars.set.iter().all(|name| changes_nothing(name));
    let mut found = walk.found;
    // What the strict reader has read whole, and knows to stay here, reaches nobody (`redis-cli set home https://…`).
    found.network = found.network && !super::look(command).stays;
    if !settled {
        found.services.clear();
    }
    if !found.network {
        return Carries { scripts: found.scripts, ..Carries::default() };
    }
    found.loaded.retain(|path| !found.files.contains(path));
    if found.loaded.is_empty() {
        found.services.clear();
    }
    found
}

/// The files that `command` writes, as far as they are named in it.
pub fn written_files(command: &str) -> Vec<String> {
    walked(command, None).written
}

fn walked(command: &str, folder: Option<&str>) -> Walk {
    let mut walk = Walk { found: Carries::default(), written: Vec::new(), vars: Vars::default(), folder: String::new(), base: folder.unwrap_or("").to_string(), elsewhere: false };
    walk.text(command, Within::default());
    walk
}

/// Whether the file or folder at `path` holds secrets by its name or place.
pub fn holds_secrets(path: &str) -> bool {
    secret_files::holds(path)
}

/// Which of the files `names` of one folder hold secrets by their name, but for those that `without` leaves out.
pub fn secret_names(names: &[String], without: &[String]) -> Vec<String> {
    secret_files::among(names, without)
}

/// Show what they read, or say something. What they write goes to the AI and nowhere else, unless it is handed on.
const SHOW: &[&str] = &[
    "awk", "base64", "bat", "cat", "cmp", "column", "cut", "date", "diff", "du", "echo", "egrep", "env", "false", "fgrep", "file", "find", "fold", "gawk", "grep", "head", "hexdump", "jq", "less",
    "ls", "md5", "md5sum", "more", "nl", "od", "paste", "printenv", "printf", "rev", "rg", "sed", "sha256sum", "shasum", "sort", "stat", "strings", "tac", "tail", "tr", "tree", "true", "uniq",
    "wc", "xxd", "yq", "test", "[", "[[", "sleep", "pwd", "seq", "which", "type",
];
/// Work on this computer's files, and send nothing.
const HERE: &[&str] = &[
    "tee", "cp", "mv", "ln", "rm", "rmdir", "mkdir", "touch", "chmod", "chown", "chgrp", "install", "dd", "cd", "pushd", "popd", "export", "declare", "typeset", "local", "readonly", "unset", "set",
    "source", ".", "eval", "tar", "zip", "unzip", "gzip", "gunzip", "zstd", "xz", "bzip2", "7z", "ssh-add", "ssh-keygen", "for", "select", "case", "done", "fi", "esac", "}", "function", "exec",
    "return", "exit", "kill", "wait", "trap", "alias", "read", "shift", "gpg", "sqlite3", "",
];
/// Take a project where it belongs, or fetch what it needs: they never count (`git push`, `npm publish`, a deploy).
const PROJECT: &[&str] = &[
    "git", "npm", "pnpm", "yarn", "bun", "pip", "pip3", "pipx", "uv", "poetry", "pipenv", "cargo", "go", "gem", "bundle", "composer", "brew", "apt", "apt-get", "dnf", "yum", "apk", "docker", "podman",
    "docker-compose", "kubectl", "helm", "terraform", "tofu", "pulumi", "vercel", "netlify", "fly", "flyctl", "wrangler", "heroku", "railway", "firebase", "serverless", "sls", "eas", "make", "just",
    "gradle", "mvn", "op", "security",
];
/// Talk to the computer that one of their words names.
const TALK: &[&str] = &[
    "curl", "wget", "nc", "ncat", "netcat", "socat", "ssh", "scp", "sftp", "rsync", "ftp", "tftp", "lftp", "telnet", "http", "https", "xh", "aria2c", "dig", "nslookup", "host", "ping", "mail", "mailx",
    "mutt", "sendmail", "ssh-copy-id", "gh", "aws", "gcloud", "az", "openssl", "psql", "mysql", "mariadb", "redis-cli", "mongosh",
];
/// …and these to a computer that their name says.
const SERVICES: &[&str] = &["aws", "gcloud", "az", "gh"];
const DATABASES: &[&str] = &["psql", "mysql", "mariadb", "redis-cli", "mongosh"];
const SHELLS: &[&str] = &["sh", "bash", "zsh", "dash", "ksh", "fish"];
/// Run code that stands in an argument or comes in as a text.
const CODE: &[&str] = &["python", "python2", "python3", "node", "nodejs", "deno", "ruby", "perl", "php", "osascript", "lua", "rscript", "tsx", "ts-node"];
/// Only change, make or ask for a file of that name.
const DONT_READ: &[&str] = &[
    "rm", "rmdir", "touch", "mkdir", "chmod", "chown", "chgrp", "ls", "stat", "test", "[", "[[", "ssh-add", "ssh-keygen", "cd", "pushd", "popd", "unset", "which", "type", "file", "du", "tree", "kill",
    "sleep", "true", "false", "return", "exit", "alias", "read", "tee",
];
/// Their first argument is what they look for or do, not a file.
const PATTERN_FIRST: &[&str] = &["grep", "egrep", "fgrep", "rg", "sed", "awk", "gawk", "jq", "yq"];
/// Their arguments are texts.
const TEXTS: &[&str] = &["echo", "printf", "tr", "date", "seq", "export", "declare", "typeset", "local", "readonly", "set", "eval", "exec", "function", "case", "esac", "fi", "}", "printenv"];

/// Where a command stands.
#[derive(Clone, Copy, Default)]
struct Within {
    depth: usize,
    /// What it writes goes into another command.
    taken: bool,
    /// …and that one only loads it (`export $(cat .env)`).
    loads: bool,
    /// Some command beside it sets variables.
    sets: bool,
    /// Its output is put into another command's words.
    sub: bool,
}

struct Walk {
    found: Carries,
    written: Vec<String>,
    vars: Vars,
    /// Where the command has changed to.
    folder: String,
    /// Where it began.
    base: String,
    /// Something in it may go anywhere, or decides where one of [`SERVICES`] goes.
    elsewhere: bool,
}

/// A command with what only runs another one taken off its front.
struct Run<'w> {
    program: String,
    /// As it was written, if that is a path.
    path: &'w str,
    args: &'w [String],
    /// `env $(cat .env) curl …`: what is filled in is settings.
    by_env: bool,
}

/// What a program does with the argument behind an option.
enum Role {
    /// It may be a file that it reads.
    Reads,
    /// It is written, is the program's own login, or is no file.
    Skip,
    /// A name that is left out.
    Leaves,
}

fn add(list: &mut Vec<String>, most: usize, what: String) {
    if list.len() < most && !list.contains(&what) {
        list.push(what);
    }
}

fn is(list: &[&str], program: &str) -> bool {
    list.contains(&program)
}

impl Walk {
    fn text(&mut self, text: &str, within: Within) {
        if within.depth >= MAX_DEPTH {
            self.elsewhere = true;
            return;
        }
        let read = loose::read(text, &mut self.vars);
        let sets = read.all.iter().any(|one| one.words.first().is_some_and(|w| w == "export"));
        let mut from = 0;
        while from < read.all.len() {
            let to = read.all[from..].iter().position(|one| !one.piped).map_or(read.all.len(), |n| from + n + 1);
            let pipe = &read.all[from..to];
            let shown = !within.taken && !read.compound && pipe.iter().all(only_shows);
            for (at, one) in pipe.iter().enumerate() {
                self.one(one, &pipe[..at], shown, Within { taken: within.taken || !shown, sets, ..within });
            }
            from = to;
        }
    }

    fn goes_to(&mut self, folder: &str) {
        self.folder = join(&self.folder, folder);
        if self.folder == "." {
            self.folder.clear();
        }
        if self.folder.len() > MAX_PATH || self.folder.matches('/').count() > MAX_FOLDERS {
            self.folder = VAR.to_string();
        }
    }

    /// `before`: what its input comes from. `shown`: what it writes is only shown to the AI.
    fn one(&mut self, one: &One, before: &[One], shown: bool, within: Within) {
        let run = resolve(&one.words);
        // `export $(cat .env)` sets what stands in the file; `export X=$(cat .env)` puts the file itself into one variable.
        let sets = !one.words.iter().any(|w| w.split_once('=').is_some_and(|(name, value)| super::read::is_name(name) && value.contains(VAR)));
        let program = run.program.as_str();
        let loads = within.loads || run.by_env || matches!(program, "source" | "." | "eval") || (sets && matches!(program, "export" | "declare" | "typeset" | "local" | "readonly"));
        for sub in &one.subs {
            let folder = self.folder.clone();
            self.text(sub, Within { depth: within.depth + 1, taken: !shown, loads, sets: false, sub: true });
            self.folder = folder;
        }
        self.found.network |= one.writes.iter().chain(&one.reads).any(|f| {
            f.strip_prefix("/dev/tcp/").or_else(|| f.strip_prefix("/dev/udp/")).is_some_and(|rest| !address::is_here(rest.split('/').next().unwrap_or("")))
        });
        let copied = matches!(run.program.as_str(), "cp" | "mv").then(|| run.args.last()).flatten();
        let teed = run.args.iter().filter(|a| run.program == "tee" && !a.starts_with('-'));
        for file in one.writes.iter().chain(copied).chain(teed).filter(|f| !f.starts_with(['&', '-']) && !f.starts_with("/dev/") && !f.contains(VAR) && f.len() <= MAX_PATH) {
            add(&mut self.written, MAX_OTHERS, join(&self.folder, file));
        }
        if !shown {
            // `while read l; do export "$l"; done < .env`, and nothing before it that could send a line.
            let loads = within.loads || (run.program == "done" && within.sets && !self.found.network);
            for file in one.reads.iter().filter(|f| !f.starts_with("/dev/")) {
                self.names(file, loads);
            }
        }
        self.run(&run, one, before, shown, within);
    }

    fn run(&mut self, run: &Run, one: &One, before: &[One], shown: bool, within: Within) {
        let program = run.program.as_str();
        if within.depth >= MAX_DEPTH {
            self.elsewhere = true;
            return;
        }
        self.goes_by(run, one);
        match program {
            "cd" | "pushd" => {
                let to = run.args.iter().find(|a| !a.starts_with('-')).map_or("~", String::as_str);
                self.goes_to(to);
                return;
            }
            "source" | "." => {
                if let Some(file) = run.args.first().filter(|f| !f.contains(VAR)) {
                    let path = join(&self.folder, file);
                    if self.is_secret(&path) {
                        add(&mut self.found.loaded, MAX_TOLD, shown_path(&path));
                    } else {
                        self.script(file);
                    }
                }
                return;
            }
            // It runs when the shell ends.
            "trap" => return run.args.first().into_iter().for_each(|text| self.text(text, Within { depth: within.depth + 1, ..within })),
            "eval" => return self.text(&run.args.join(" "), Within { depth: within.depth + 1, ..within }),
            "find" => {
                // What it runs on each file is a command of its own.
                if let Some(at) = run.args.iter().position(|a| matches!(a.as_str(), "-exec" | "-execdir" | "-ok" | "-okdir")) {
                    let end = run.args[at..].iter().position(|a| a == ";" || a == "+").map_or(run.args.len(), |n| at + n);
                    let inner = resolve(&run.args[at + 1..end]);
                    self.run(&inner, one, before, false, Within { depth: within.depth + 1, ..within });
                    run.args[..at].iter().for_each(|a| self.named(a, within.loads, false));
                    return;
                }
            }
            _ => {}
        }
        if is(SHELLS, program) {
            let code = run.args.iter().position(|a| a.starts_with('-') && !a.starts_with("--") && a.ends_with('c'));
            let inner = Within { depth: within.depth + 1, ..within };
            if let Some(text) = code.and_then(|at| run.args.get(at + 1)) {
                return self.text(text, inner);
            }
            if script_of(run).is_none() {
                self.text(&one.body, inner);
                // `echo 'curl …' | sh`.
                if let Some(said) = before.last().map(|b| resolve(&b.words)).filter(|b| matches!(b.program.as_str(), "echo" | "printf")) {
                    self.text(&said.args.join(" "), inner);
                }
            }
        }
        self.scripts(run, one, before);
        self.environment(run, shown);
        self.network(run, one);
        if !shown {
            self.arguments(run, one, within);
        }
    }

    // ---- The network ------------------------------------------------------------------------------

    fn network(&mut self, run: &Run, one: &One) {
        self.found.network = self.found.network || reaches(run, one);
    }

    /// Whether `run` goes where its name says, nowhere, or who knows where.
    fn goes_by(&mut self, run: &Run, one: &One) {
        let program = run.program.as_str();
        let writes = one.writes.iter().chain(&one.reads).any(|f| f.starts_with("/dev/tcp/") || f.starts_with("/dev/udp/"));
        if is(SERVICES, program) && run.path == program && !writes {
            // `env HTTPS_PROXY=… aws`.
            let front = &one.words[..one.words.len().saturating_sub(run.args.len())];
            self.elsewhere |= front.iter().filter_map(|w| w.split_once('=')).any(|(name, _)| !changes_nothing(name));
            let mut before = "";
            for arg in run.args {
                let (name, value) = arg.split_once('=').unwrap_or((before, arg));
                self.elsewhere |= name.starts_with('-') && beginning::says_where(name) && (value.contains("://") || beginning::elsewhere(value));
                before = arg;
            }
            if talks(run) {
                add(&mut self.found.services, MAX_TOLD, program.to_string());
            } else {
                // `aws configure set endpoint_url …`, `gh alias set …`: it goes elsewhere from now on.
                self.elsewhere = true;
            }
            return;
        }
        // A name of its own may stand for any of them, and a script or an unknown program may do anything.
        let quiet = (is(SHOW, program) || is(HERE, program)) && !matches!(program, "alias" | "function" | "exec") && !runs_more(run);
        // Its orders stand in the command and are read there, or come from who knows where (`aws … | sh`).
        let told = !one.body.is_empty() || run.args.iter().any(|a| a.starts_with('-') && !a.starts_with("--") && a.ends_with('c'));
        let shell = is(SHELLS, program) && script_of(run).is_none() && told;
        // A file written before it may be one that it reads where to go from.
        let settles = is(&["tee", "cp", "mv", "ln", "dd", "install", "sed"], program) || one.writes.iter().any(|f| !f.starts_with("/dev/") && !f.starts_with('&'));
        self.elsewhere |= settles && self.found.services.is_empty();
        let loads = matches!(program, "source" | ".") && !run.args.first().is_some_and(|f| self.is_secret(&join(&self.folder, f)));
        self.elsewhere |= writes || loads || !(quiet || shell);
    }

    // ---- The environment, and logins ----------------------------------------------------------------

    fn environment(&mut self, run: &Run, shown: bool) {
        if shown {
            return;
        }
        let none = run.args.is_empty();
        self.found.environment |= match run.program.as_str() {
            "env" | "printenv" | "set" => none,
            "export" | "declare" | "typeset" => run.args.iter().all(|a| matches!(a.as_str(), "-p" | "-x" | "-px" | "-xp")),
            _ => false,
        };
        if let Some(whose) = login(run) {
            add(&mut self.found.logins, MAX_TOLD, whose.to_string());
        }
    }

    // ---- Scripts ----------------------------------------------------------------------------------

    fn script(&mut self, file: &str) {
        if !file.is_empty() && file.len() <= MAX_PATH && !file.contains([VAR, '\n']) {
            add(&mut self.found.scripts, MAX_TOLD, shown_path(&join(&self.folder, file)));
        }
    }

    fn scripts(&mut self, run: &Run, one: &One, before: &[One]) {
        if let Some(file) = script_of(run) {
            // `sh -x .env` writes out what it reads.
            self.name(file, false);
            return self.script(file);
        }
        let runs = is(SHELLS, &run.program) || is(CODE, &run.program);
        if runs && !run.args.iter().any(|a| takes_code(a)) {
            one.reads.iter().for_each(|f| self.script(f));
            if let Some(cat) = before.last().map(|b| resolve(&b.words)).filter(|b| b.program == "cat") {
                cat.args.iter().filter(|a| !a.starts_with('-')).for_each(|f| self.script(f));
            }
        }
    }

    // ---- Files ------------------------------------------------------------------------------------

    fn is_secret(&self, path: &str) -> bool {
        secret_files::holds(&join(&self.base, path))
    }

    /// Every file that `word` may name, however it stands in it (`@.env`, `file=@.env;type=x`, `.env:/x`).
    fn names(&mut self, word: &str, loads: bool) {
        self.named(word, loads, true);
    }

    fn named(&mut self, word: &str, loads: bool, others: bool) {
        if word.contains("://") && !word.contains("file://") {
            return;
        }
        let word = word.strip_prefix("file://").unwrap_or(word);
        let glued = word.strip_prefix('-').filter(|w| !w.starts_with('-')).and_then(|w| w.char_indices().nth(1).map(|(at, _)| &w[at..]));
        let parts = word.split(['=', '@', ',', ';', '<', ':']).filter(|p| p.len() < word.len()).take(MAX_PARTS);
        for part in std::iter::once(word).chain(glued).chain(parts) {
            if self.name(part, loads) || !others {
                continue;
            }
            // More than a plain word: nobody is asked for it, it is only looked for.
            let whole = part.len() == word.len() || word.contains(['@', '<']);
            let file = whole && !part.starts_with('-') && !part.contains([VAR, '*', '?', '[', '\n', '@', ':']) && !part.contains("  ") && part.bytes().any(|b| !b.is_ascii_digit() && b != b'.');
            if file || part == "." {
                self.other(part);
            }
        }
    }

    fn other(&mut self, path: &str) {
        if !path.is_empty() && path.len() <= MAX_PATH && !path.contains("{}") && !secret_files::is_open(&join(&self.folder, path)) {
            add(&mut self.found.others, MAX_OTHERS, shown_path(&join(&self.folder, path)));
        }
    }

    /// An argument that counts if it is a folder with a file of the list in it.
    fn a_folder(&mut self, arg: &str) {
        let path = join(&self.folder, arg);
        if !matches!(arg, "" | "-" | "{}") && !arg.contains([VAR, '*', '?', '[', ':']) && !self.is_secret(&path) && !secret_files::is_open(&path) {
            add(&mut self.found.folders, MAX_TOLD, shown_path(&path));
        }
    }

    /// Notes `path` if it holds secrets by its name or place.
    fn name(&mut self, path: &str, loads: bool) -> bool {
        if path.is_empty() || path.len() > MAX_PATH || path.starts_with('-') {
            return false;
        }
        let path = join(&self.folder, path);
        if path.starts_with("/proc/") && path.ends_with("/environ") {
            self.found.environment = true;
            return true;
        }
        let secret = self.is_secret(&path);
        if secret {
            add(if loads { &mut self.found.loaded } else { &mut self.found.files }, MAX_TOLD, shown_path(&path));
        }
        secret
    }

    fn arguments(&mut self, run: &Run, one: &One, within: Within) {
        let program = run.program.as_str();
        let loads = within.loads || program == "dotenv";
        // The names that `ls` shows may be what the next command reads.
        if is(DONT_READ, program) && !(program == "ls" && (one.piped || within.sub)) {
            return;
        }
        if is(CODE, program) {
            let code = run.args.iter().position(|a| takes_code(a)).and_then(|at| run.args.get(at + 1));
            for text in code.into_iter().chain((!one.body.is_empty()).then_some(&one.body)) {
                self.code(text, within);
            }
        }
        if program.ends_with("awk") {
            run.args.iter().filter(|a| a.contains('"')).for_each(|a| self.code(a, within));
        }
        if matches!(program, "sftp" | "ftp" | "lftp") {
            for word in one.body.split_whitespace().chain(run.args.iter().filter(|a| a.contains(' ')).flat_map(|a| a.split([' ', ';']))) {
                self.named(word, loads, word.contains(['.', '/']));
            }
        }
        if (is(TEXTS, program) && !one.piped) || (is(PROJECT, program) && !docker_runs(run) && !git_shows(run)) {
            return;
        }
        let code_at = run.args.iter().position(|a| is(CODE, program) && takes_code(a));
        let script = script_of(run);
        // The words before it say what is to be done.
        let verb = match program {
            "aws" => run.args.iter().position(|a| matches!(a.as_str(), "cp" | "mv" | "sync")),
            "for" | "select" => Some(1),
            // What it is asked for there.
            "gh" if run.args.first().is_some_and(|a| a == "api") => Some(1),
            _ => None,
        };
        let copies = matches!(program, "cp" | "mv" | "ln" | "install" | "scp" | "rsync") || (program == "aws" && verb.is_some());
        let plain = run.args.iter().filter(|a| !a.starts_with('-')).count();
        let last = if copies && plain > 1 { run.args.iter().rposition(|a| !a.starts_with('-')) } else { None };
        let whole_folder = match program {
            "rsync" | "tar" | "zip" => true,
            "scp" => run.args.iter().any(|a| a.starts_with('-') && a.contains('r')),
            _ => false,
        };
        let mut pattern = is(PATTERN_FIRST, program) && !run.args.iter().any(|a| matches!(a.as_str(), "-e" | "-f" | "--files" | "--expression"));
        let mut tar_file = false;
        let mut option: Option<&str> = None;
        // The last one, however many words stand behind it.
        let mut latest = "";
        for (at, arg) in run.args.iter().enumerate() {
            if Some(at) == last || verb.is_some_and(|v| at <= v) || Some(at) == code_at.map(|c| c + 1) || script.is_some_and(|s| std::ptr::eq(s, arg.as_str())) {
                option = None;
                continue;
            }
            let before = option.take();
            if arg.starts_with('-') && arg.len() > 1 {
                option = Some(arg);
                latest = arg;
                if let Some((name, value)) = arg.split_once('=').filter(|_| arg.starts_with("--")) {
                    option = None;
                    self.valued(run, name, value, loads);
                } else if program == "tar" && !arg.starts_with("--") && arg.ends_with('f') {
                    tar_file = !arg.contains(['x', 't']);
                } else if program == "curl" && arg.starts_with("-T") && arg.len() > 2 {
                    self.names(&arg[2..], loads);
                } else if !arg.starts_with("--") && arg.contains(['@', '.', '/']) && !matches!(role(program, &arg.chars().take(2).collect::<String>()), Role::Skip) {
                    self.names(arg, loads);
                }
                continue;
            }
            if std::mem::take(&mut tar_file) || (program == "tar" && at == 0 && arg.bytes().all(|b| b.is_ascii_alphabetic())) {
                tar_file = at == 0 && arg.contains('f') && !arg.contains(['x', 't']);
                continue;
            }
            if let Some(name) = before.filter(|b| takes_value(program, b)) {
                if matches!(program, "tar") && matches!(name, "-C" | "--directory") {
                    self.goes_to(arg);
                    continue;
                }
                self.valued(run, name, arg, loads);
                continue;
            }
            if std::mem::take(&mut pattern) || arg == "-" {
                continue;
            }
            if program == "zip" && latest == "-x" {
                add(&mut self.found.without, MAX_TOLD, arg.clone());
                continue;
            }
            match program {
                // What follows the host runs there.
                "ssh" => return,
                "curl" | "wget" | "http" | "https" | "xh" | "aria2c" if !arg.starts_with("file:") && !arg.contains(['@', '<']) => {
                    // An address. Behind an option it might be a file of the option's.
                    if address::bare_address(arg).is_none() && !address::is_here(arg.split([':', '/']).next().unwrap_or("")) {
                        self.named(arg, loads, before.is_some());
                    }
                }
                "scp" | "rsync" | "sftp" if is_remote(arg) => {}
                "docker" | "podman" => self.named(arg, loads, false),
                "nc" | "ncat" | "netcat" | "telnet" | "ftp" | "sftp" | "dig" | "nslookup" | "host" | "ping" | "mail" | "mailx" | "mutt" | "ssh-copy-id" if address::bare_address(arg).is_some() => {}
                _ => {
                    self.named(arg, loads, !is(TEXTS, program) && looks_like_file(program, arg));
                    if whole_folder && self.found.folders.len() < MAX_TOLD {
                        self.a_folder(arg);
                    }
                }
            }
        }
    }

    /// The argument `value` of the option `name`.
    fn valued(&mut self, run: &Run, name: &str, value: &str, loads: bool) {
        let program = run.program.as_str();
        match role(program, name) {
            // `curl -H @FILE` takes its headers out of one.
            Role::Skip if program == "curl" && matches!(name, "-H" | "--header") && value.starts_with('@') => self.names(&value[1..], loads),
            Role::Skip => {}
            Role::Leaves => add(&mut self.found.without, MAX_TOLD, value.to_string()),
            Role::Reads => match program {
                "curl" if matches!(name, "-T" | "--upload-file") => {
                    self.names(value, loads);
                    self.a_folder(value);
                }
                // Only what stands behind an `@` or a `<` is a file.
                "curl" if !matches!(name, "-K" | "--config" | "--url") => {
                    if let Some(at) = value.find(['@', '<']).filter(|_| !value.contains("://")) {
                        self.names(value[at + 1..].split(';').next().unwrap_or(""), loads);
                    }
                }
                "docker" | "podman" if !matches!(name, "-v" | "--volume" | "--mount") => {}
                _ => self.named(value, loads, looks_like_file(program, value)),
            },
        }
    }

    /// The files that a text in another language names: the strings in it.
    fn code(&mut self, text: &str, within: Within) {
        let loads = within.loads;
        let mut open: Option<(char, usize)> = None;
        for (at, c) in text.char_indices().filter(|(_, c)| matches!(c, '\'' | '"' | '`')) {
            match open {
                Some((by, from)) if by == c => {
                    let inside = &text[from..at];
                    self.named(inside, loads, inside.contains(['.', '/']) && !inside.contains(' '));
                    // A command that the code runs.
                    if c == '`' || (inside.contains(' ') && inside.split([' ', '/', ';', '|']).any(|w| is(TALK, w))) {
                        self.text(inside, Within { depth: within.depth + 1, taken: true, ..within });
                    }
                    open = None;
                }
                Some(_) => {}
                None => open = Some((c, at + 1)),
            }
        }
        for whole in ["process.env", "os.environ"] {
            let bare = |rest: &str| !rest.starts_with(['.', '[', '?']);
            self.found.environment |= text.match_indices(whole).any(|(at, _)| bare(&text[at + whole.len()..])) || text.contains(&format!("{whole}.copy()"));
        }
    }
}

/// Whether `path` is one that a person would call a file: enough to look for it.
fn looks_like_file(program: &str, word: &str) -> bool {
    let shows = is(SHOW, program) || is(HERE, program) || is(&["scp", "rsync", "socat"], program);
    (shows || word.contains(['.', '/', '@'])) && !(word.contains(' ') && !word.starts_with(['/', '~', '.']))
}

fn is_remote(arg: &str) -> bool {
    arg.contains("://") || arg.split('/').next().is_some_and(|first| first.contains(':'))
}

/// `path` as seen from `folder`: without `./`, and with `..` taken out.
fn join(folder: &str, path: &str) -> String {
    let whole = if path.starts_with(['/', '~']) || folder.is_empty() { path.to_string() } else { format!("{folder}/{path}") };
    // A folder is one of these already.
    if !path.split('/').any(|p| matches!(p, "." | ".." | "")) {
        return whole;
    }
    let mut parts: Vec<&str> = Vec::new();
    for part in whole.split('/') {
        match part {
            "" | "." => {}
            ".." if parts.last().is_some_and(|p| !matches!(*p, ".." | "~")) => {
                parts.pop();
            }
            part => parts.push(part),
        }
    }
    let joined = parts.join("/");
    if whole.starts_with('/') {
        format!("/{joined}")
    } else if joined.is_empty() && !whole.is_empty() {
        ".".to_string()
    } else {
        joined
    }
}

fn shown_path(path: &str) -> String {
    path.replace(VAR, "…")
}

/// Whether `find` or `awk` starts programs of its own.
fn runs_more(run: &Run) -> bool {
    let program = run.program.as_str();
    run.args.iter().any(|a| (program == "find" && a.starts_with("-exec")) || (program.ends_with("awk") && a.contains(['|', '(']) && a.contains("system") || a.contains("| \"")))
}

/// Whether `one` only shows something, and to nobody but the AI.
fn only_shows(one: &One) -> bool {
    let run = resolve(&one.words);
    let quiet = one.writes.iter().all(|f| f == "/dev/null" || f == "/dev/stderr" || f == "/dev/stdout");
    let program = run.program.as_str();
    let bare = matches!(program, "set" | "export" | "declare" | "typeset") && run.args.iter().all(|a| a.starts_with('-') && a.len() > 1);
    quiet && !runs_more(&run) && ((program.is_empty() && one.subs.is_empty()) || is(SHOW, program) || bare || login(&run).is_some())
}

/// Whose login a command writes out.
fn login(run: &Run) -> Option<&'static str> {
    let has = |words: &[&str]| words.iter().all(|w| run.args.iter().any(|a| a == w));
    let begins = |words: &[&str]| run.args.iter().map(String::as_str).filter(|a| !a.starts_with('-')).take(words.len()).eq(words.iter().copied());
    match run.program.as_str() {
        "gh" if begins(&["auth", "token"]) || (begins(&["auth", "status"]) && (has(&["--show-token"]) || has(&["-t"]))) => Some("gh"),
        "security" if run.args.first().is_some_and(|a| a.starts_with("find-") && a.ends_with("-password")) && run.args.iter().any(|a| a.starts_with('-') && a.contains(['w', 'g'])) => Some("the keychain"),
        "security" if begins(&["dump-keychain"]) => Some("the keychain"),
        "aws" if begins(&["configure", "export-credentials"]) => Some("aws"),
        "op" if begins(&["read"]) => Some("1Password"),
        "git" if begins(&["credential", "fill"]) => Some("git"),
        _ => None,
    }
}

fn docker_runs(run: &Run) -> bool {
    matches!(run.program.as_str(), "docker" | "podman") && matches!(run.args.first().map(String::as_str), Some("run" | "exec"))
}

/// Whether git writes out what a file holds.
fn git_shows(run: &Run) -> bool {
    run.program == "git" && run.args.iter().any(|a| matches!(a.as_str(), "show" | "diff" | "cat-file" | "archive" | "grep" | "log" | "blame"))
}

/// Whether a simple command talks to another computer.
fn reaches(run: &Run, one: &One) -> bool {
    let program = run.program.as_str();
    if is(TALK, program) {
        return talks(run);
    }
    if (is(SHOW, program) || is(HERE, program) || is(PROJECT, program)) && !docker_runs(run) {
        return false;
    }
    let mut hosts = Vec::new();
    address::named_in(&run.args.join("\n"), &mut hosts);
    address::named_in(&one.body, &mut hosts);
    !hosts.is_empty()
}

/// Whether a variable that the command sets leaves alone where a program is, and where it goes.
fn changes_nothing(name: &str) -> bool {
    const KNOWN: &[&str] = &["AWS_PROFILE", "AWS_REGION", "AWS_DEFAULT_REGION", "AWS_DEFAULT_OUTPUT", "CLOUDSDK_CORE_PROJECT"];
    let own = name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_') && !name.contains("path") && !name.contains("proxy");
    own || KNOWN.contains(&name)
}

fn talks(run: &Run) -> bool {
    let first = run.args.iter().map(String::as_str).find(|a| !a.starts_with('-')).unwrap_or("");
    match run.program.as_str() {
        "openssl" => return run.args.iter().any(|a| a == "s_client"),
        "gh" => return !matches!(first, "" | "auth" | "config" | "alias" | "completion" | "help" | "extension"),
        "aws" => return !matches!(first, "" | "configure" | "help"),
        "gcloud" => return !matches!(first, "" | "auth" | "config" | "components" | "help" | "info"),
        "az" => return !matches!(first, "" | "login" | "logout" | "account" | "config" | "configure" | "help"),
        "scp" | "rsync" => return run.args.iter().any(|a| !a.starts_with('-') && (is_remote(a) || a.starts_with(VAR))),
        _ => {}
    }
    // Where it goes: the words that may be an address, all of this computer or not.
    let mut hosts = Vec::new();
    // Beside a database's client a word alone is no address.
    let mut words = String::from(if is(DATABASES, &run.program) { &run.program } else { "curl" });
    let mut option = "";
    for arg in run.args {
        let data = takes_value(&run.program, option) && !matches!(option, "--url" | "-x" | "--proxy" | "-h" | "--host");
        if !data {
            words.push(' ');
            words.push_str(arg);
        }
        option = arg;
    }
    address::named_in(&words, &mut hosts);
    if !hosts.is_empty() {
        return true;
    }
    if is(DATABASES, &run.program) {
        let given = run.args.iter().position(|a| a == "-h" || a == "--host").and_then(|at| run.args.get(at + 1)).map(String::as_str);
        let given = given.or_else(|| run.args.iter().find_map(|a| a.strip_prefix("--host=")));
        return given.is_some_and(|h| !address::is_here(h) && !h.starts_with('/'));
    }
    let (mut here, mut unknown) = (false, false);
    let mut before = "";
    for arg in run.args {
        let place = arg.rsplit("://").next().unwrap_or(arg);
        let place = place[..place.find(['/', '?', '#']).unwrap_or(place.len())].rsplit('@').next().unwrap_or("");
        let host = address::without_port(place).to_ascii_lowercase();
        here |= address::is_here(&host) || arg == "-U" || (place.starts_with(':') && place.len() > 1);
        unknown |= host.contains(VAR) && !takes_value(&run.program, before) && !before.starts_with("--");
        unknown |= matches!(arg.as_str(), "-x" | "--proxy" | "--connect-to" | "--resolve" | "--preproxy");
        before = arg;
    }
    let listens = matches!(run.program.as_str(), "nc" | "ncat" | "netcat") && run.args.iter().any(|a| a.starts_with('-') && !a.starts_with("--") && a.contains('l'));
    !(run.args.is_empty() || listens || (here && !unknown))
}

/// Whether the next word belongs to the option `name`.
fn takes_value(program: &str, name: &str) -> bool {
    if !name.starts_with('-') || name.len() < 2 {
        return false;
    }
    if matches!(role(program, name), Role::Skip | Role::Leaves) {
        return true;
    }
    match program {
        "curl" => {
            matches!(name, "-d" | "-F" | "-T" | "-b" | "-K" | "-r" | "-C" | "-t" | "-Q" | "-z" | "-Y" | "-y" | "-P" | "-x" | "-e")
                || ["--data", "--form", "--json", "--url-query", "--upload-file", "--cookie", "--config", "--url", "--proxy", "--retry", "--range", "--variable"].iter().any(|o| name.starts_with(o))
        }
        "tar" => matches!(name, "-C" | "--directory" | "-T" | "--files-from"),
        "docker" | "podman" => matches!(name, "-v" | "--volume" | "--mount"),
        _ => false,
    }
}

/// What the option `name` says of its argument.
fn role(program: &str, name: &str) -> Role {
    let skip = match name {
        "--exclude" | "--exclude-dir" => return Role::Leaves,
        "--netrc-file" | "--kubeconfig" | "--env-file" | "--exclude-from" | "--exclude-file" | "--output" | "--out" | "--outfile" | "--out-file" | "--output-file" | "--output-document" => true,
        // Whoever writes the program decides what it does with them.
        "--cert" | "--key" | "--cacert" => !is(CODE, program),
        "-o" => !is(SHOW, program) && !is(&["tar", "zip", "cp", "nc", "ncat", "netcat"], program) || program == "sort",
        _ => match program {
            "curl" => matches!(
                name,
                "-E" | "-D" | "-c" | "-H" | "-A" | "-u" | "-X" | "-m" | "-w" | "-b" | "--capath" | "--pubkey" | "--proxy-cert" | "--proxy-key" | "--proxy-cacert" | "--dump-header" | "--cookie-jar" | "--trace"
                    | "--trace-ascii" | "--stderr" | "--etag-save" | "--header" | "--user-agent" | "--user" | "--request" | "--max-time" | "--write-out" | "--cookie"
            ),
            "wget" => matches!(name, "-O" | "-a" | "-P" | "--certificate" | "--private-key" | "--ca-certificate" | "--ca-directory" | "--directory-prefix" | "--append-output" | "--header"),
            "ssh" | "scp" | "sftp" | "ssh-copy-id" => matches!(name, "-i" | "-F" | "-S" | "-p" | "-P" | "-l" | "-L" | "-R" | "-D" | "-J" | "-W" | "-b" | "-c" | "-E" | "-e" | "-m" | "-O" | "-Q" | "-w" | "-B" | "-I"),
            "rsync" => matches!(name, "-e" | "--rsh" | "-f" | "--filter" | "--log-file" | "-M"),
            "http" | "https" | "xh" => matches!(name, "--cert-key" | "--verify" | "-a" | "--auth"),
            "openssl" => matches!(name, "-cert" | "-key" | "-CAfile" | "-CApath" | "-cert_chain" | "-connect" | "-servername" | "-out" | "-keyout" | "-subj" | "-passout" | "-passin"),
            "psql" | "mysql" | "mariadb" | "redis-cli" => name.starts_with("--ssl") || matches!(name, "-h" | "-U" | "-u" | "-p" | "-d" | "-c" | "-e" | "--host"),
            "gh" => matches!(name, "-t" | "-b" | "-R" | "-q" | "--title" | "--body" | "--repo" | "-p" | "--pattern" | "--json" | "--jq" | "--template" | "-H"),
            "python" | "python3" => name == "-m",
            _ => false,
        },
    };
    if skip { Role::Skip } else { Role::Reads }
}

/// Whether an interpreter's option is followed by code.
fn takes_code(arg: &str) -> bool {
    matches!(arg, "-c" | "-e" | "-p" | "-r" | "-pe" | "-ne" | "-ce" | "eval" | "--eval" | "--print" | "-E")
}

/// The file that a command runs as a script.
fn script_of<'w>(run: &Run<'w>) -> Option<&'w str> {
    let program = run.program.as_str();
    if !(is(SHELLS, program) || is(CODE, program)) {
        let own = ["/bin/", "/sbin/", "/usr/", "/opt/", "/Applications/", "/System/", "/Library/"];
        return (run.path.contains('/') && !run.path.contains(VAR) && !own.iter().any(|o| run.path.starts_with(o))).then_some(run.path);
    }
    let mut args = run.args.iter();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "run" if program == "deno" => {}
            // Behind a module's name, or code, no file of a script's follows.
            "-" | "-m" | "-s" => return None,
            a if takes_code(a) && !(program == "node" && a == "-r") => return None,
            "-r" | "--require" | "--import" | "--loader" | "-W" | "-X" | "-O" | "--env-file" => {
                args.next();
            }
            a if a.starts_with(['-', '+']) => {}
            a => return Some(a),
        }
    }
    None
}

/// Takes off what only runs the rest: `sudo -n env A=b curl …` is `curl …`.
fn resolve(words: &[String]) -> Run<'_> {
    let mut rest = words;
    let mut by_env = false;
    loop {
        let Some(first) = rest.first() else { return Run { program: String::new(), path: "", args: &[], by_env } };
        let name = first.rsplit('/').next().unwrap_or(first).to_ascii_lowercase();
        let args = &rest[1..];
        // Their options that take a word; what follows those runs.
        let takes: &[&str] = match name.as_str() {
            "env" => &["-u", "-C", "-P", "-S"],
            "sudo" | "doas" => &["-u", "-g", "-h", "-p", "-C", "-r", "-t", "-T", "-U", "-D", "-R"],
            "nice" | "watch" => &["-n"],
            "xargs" => &["-I", "-n", "-P", "-L", "-d", "-a", "-s", "-E", "-J"],
            "timeout" | "gtimeout" => &["-k", "-s"],
            "nohup" | "exec" | "builtin" | "caffeinate" | "noglob" | "nocorrect" | "setsid" | "stdbuf" | "busybox" | "npx" | "bunx" | "pnpx" => &["-w", "-t", "-p", "--package"],
            "command" if !args.first().is_some_and(|a| matches!(a.as_str(), "-v" | "-V")) => &[],
            "uv" | "poetry" | "pipenv" | "rye" | "op" | "doppler" if args.first().is_some_and(|a| a == "run") => &["run", "--with", "--env-file", "-p", "--python", "--package", "--project", "--directory"],
            "pnpm" | "yarn" | "npm" | "bun" if args.first().is_some_and(|a| matches!(a.as_str(), "dlx" | "exec" | "x")) => &["--package", "-p"],
            _ => &[],
        };
        let runs = !takes.is_empty() || name == "command" && !args.first().is_some_and(|a| a.starts_with("-v") || a.starts_with("-V"));
        // Bun runs files and code, and is a package manager too.
        if name == "bun" {
            let file = |a: &String| [".ts", ".js", ".mjs", ".tsx"].iter().any(|end| a.ends_with(end));
            let from = usize::from(args.first().is_some_and(|a| a == "run"));
            if args.get(from).is_some_and(|a| file(a) || takes_code(a)) {
                return Run { program: "node".into(), path: "node", args: &args[from..], by_env };
            }
        }
        if !runs {
            return Run { program: name, path: first, args, by_env };
        }
        let mut at = 0;
        if matches!(name.as_str(), "uv" | "poetry" | "pipenv" | "rye" | "op" | "doppler" | "pnpm" | "yarn" | "npm" | "bun") {
            at = 1;
        }
        let mut seconds = name.ends_with("timeout");
        while let Some(arg) = args.get(at) {
            let filled = name == "env" && arg.starts_with(VAR);
            by_env |= filled;
            let sets = filled || arg.split_once('=').is_some_and(|(n, _)| super::read::is_name(n));
            if takes.contains(&arg.as_str()) && arg != "run" {
                at += 2;
            } else if arg.starts_with('-') || sets || std::mem::take(&mut seconds) {
                at += 1;
            } else {
                break;
            }
        }
        rest = args.get(at..).unwrap_or(&[]);
        if rest.is_empty() {
            return Run { program: name, path: first, args: rest, by_env };
        }
        // `uv run x.py`.
        if rest[0].ends_with(".py") && name == "uv" {
            return Run { program: "python3".into(), path: "python3", args: rest, by_env };
        }
    }
}
