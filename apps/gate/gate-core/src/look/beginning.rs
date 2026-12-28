//! What a yes for the rest of a session may hold for, where quis doesn't know what a program does with a value: commands
//! that begin with the same words (`npm test`), or a database's own program on this computer (`pg_dump`).
//!
//! Honest work gets its password in the command (`DATABASE_URL=… pytest -q`), again and again and each time a little
//! different. So a yes holds for what a project runs under a name, and for tools that work on a project. It is a list of
//! what is known, never "any program", and three things are never on it: a program that is told what to do in the command
//! itself (`python -c`, `sh -c`, `psql -c '\! …'`), one that talks to the network by itself (`curl`), and a command that
//! names another computer: a yes for one that named none would cover it.
//!
//! An AI seldom writes a command alone: `cd api && DATABASE_URL=… npm test 2>&1 | tail -20`. What a yes may hold for is told by
//! the one command in it that quis doesn't know, where everything beside it is known to stay here.

use super::programs::{climbs, file_ok, known, settings, variable_ok, Place};
use super::read::{Input, Simple, Word, VAR};
use super::{address, databases, Lasting};

/// Run what a project says under a name, so that a yes for the name and the next word means something.
const RUNNERS: &[&str] = &["npm", "pnpm", "yarn", "bun"];
const PROJECT_RUN: &[&str] = &["test", "start", "build", "lint", "dev", "check"];
/// Work on the project they stand in, whatever the next word is.
const ALONE: &[&str] = &["pytest", "vitest", "jest", "tox", "rspec", "phpunit", "mvn", "gradle", "alembic", "flask", "uvicorn", "gunicorn", "celery", "dbt"];
/// The next word says what: a target or a task of the project's.
const TASKS: &[&str] = &["make", "just", "task", "rake", "rails", "dotnet", "swift"];
/// The tools of a project that `npx` and its like start.
const TOOLS: &[&str] = &["prisma", "drizzle-kit", "knex", "typeorm", "sequelize", "vitest", "jest", "playwright", "tsx", "next", "vite"];
/// The modules that `python -m` runs.
const MODULES: &[&str] = &["pytest", "unittest", "flask", "django", "alembic", "uvicorn"];
/// A database's own programs.
const DATABASES: &[&str] = &["pg_dump", "pg_restore", "createdb", "dropdb", "psql", "mysql", "mysqldump", "mysqladmin", "mongosh", "redis-cli"];
/// Run code that stands in the command, behind one of [`CODE_OPTIONS`]; and what starts another program.
const CODE: &[&str] = &["python", "python3", "node", "deno", "bun", "ruby", "perl", "php", "tsx", "lua", "manage.py"];
const CODE_OPTIONS: &[&str] = &["-c", "-e", "-p", "-r", "-pe", "-ne", "--command", "--eval", "--print", "--run", "-"];
const STARTERS: &[&str] = &["sh", "bash", "zsh", "dash", "ash", "ksh", "fish", "env", "xargs", "awk", "find", "busybox", "openssl", "eval", "exec", "sudo", "su", "timeout", "nohup"];

/// What a lasting yes for a command of `all` these may hold for.
pub(super) fn beginning(all: &[Simple]) -> Lasting {
    let place = Place { climbs: climbs(all), ..Place::default() };
    let beside = |one: &Simple| {
        let mut to = Vec::new();
        sets_the_shell(one) || (known(one, &Place { input: &one.input, ..place }, &mut to) && to.is_empty())
    };
    let mut unknown = all.iter().enumerate().filter(|(_, one)| !beside(one));
    let (Some((at, one)), None) = (unknown.next(), unknown.next()) else { return Lasting::Same };
    // What stands before it may not write a file that it then runs, nor say where it goes.
    let quiet = all[..at].iter().all(|b| writes_nothing(b) && !names_another(&b.words));
    if quiet { of_one(one, &place) } else { Lasting::Same }
}

/// `set -a`, and `. .env` beside it: how settings are loaded. What another file does when it is loaded nobody knows.
fn sets_the_shell(one: &Simple) -> bool {
    if !one.files.is_empty() || one.input != Input::Nothing || one.words.iter().any(|w| w.vars || w.glob || w.assign.is_some()) {
        return false;
    }
    let words: Vec<&str> = one.words.iter().map(|w| w.text.as_str()).collect();
    match words[..] {
        ["source" | ".", file] => is_env(file),
        ["set", ref options @ ..] => {
            !options.is_empty()
                && options.iter().all(|o| matches!(*o, "allexport" | "errexit" | "nounset" | "pipefail") || (o.len() > 1 && o.starts_with(['-', '+']) && o[1..].bytes().all(|b| b"aeuo".contains(&b))))
        }
        _ => false,
    }
}

fn is_env(file: &str) -> bool {
    let name = file.rsplit('/').next().unwrap_or("");
    name == ".env" || [".env.", ".env-", ".env_"].iter().any(|start| name.starts_with(start))
}

/// Programs that write no file of a content that the command chooses, unless their output goes into one.
const QUIET: &[&str] = &[
    "cd", "export", "unset", "set", "source", ".", "echo", "printf", "pwd", "ls", "cat", "head", "tail", "grep", "rg", "wc", "date", "sleep", "test", "[", "true", "false", "mkdir", "touch", "rm",
];

fn writes_nothing(one: &Simple) -> bool {
    let program = one.words.iter().find(|w| w.assign.is_none());
    program.is_none_or(|p| QUIET.contains(&p.text.as_str())) && one.files.iter().all(|f| f.text == "/dev/null")
}

/// What it may hold for by `one`, the only command that quis doesn't know.
fn of_one(one: &Simple, place: &Place) -> Lasting {
    let Some((set, words)) = without_starters(&one.words) else { return Lasting::Same };
    if !one.files.iter().all(|f| file_ok(f, place)) || names_another(set) {
        return Lasting::Same;
    }
    let Some((program, args)) = words.split_first() else { return Lasting::Same };
    if program.plain && DATABASES.contains(&program.text.as_str()) {
        let ok = databases::here(&program.text, args, &Place { input: &one.input, ..*place }) && !names_another(args);
        return if ok { Lasting::Here(program.text.clone()) } else { Lasting::Same };
    }
    if one.input != Input::Nothing || names_another(words) || (program.text != "docker" && holds_orders(args)) {
        return Lasting::Same;
    }
    begins(words, true).map_or(Lasting::Same, Lasting::Begin)
}

/// The most of `time`, `timeout`, `nice`, `nohup` and `env` that stand in front of a program.
const MAX_STARTERS: usize = 4;

/// The words of a command with what only starts it taken off its front: those that stood there, and the rest. `None` where a
/// variable among them, or an option, isn't known to be harmless.
fn without_starters(words: &[Word]) -> Option<(&[Word], &[Word])> {
    let harmless = |w: &Word| w.assign.is_some_and(|at| variable_ok(&w.text[..at], &w.text[at + 1..]) || names_this_computer(&w.text[..at], &w.text[at + 1..]));
    // Assignments, where a shell reads them: at the beginning and behind its own word `time`.
    let sets = |from: usize| -> Option<usize> {
        let n = words[from..].iter().take_while(|w| w.assign.is_some()).count();
        words[from..from + n].iter().all(harmless).then_some(from + n)
    };
    let mut at = sets(0)?;
    for _ in 0..=MAX_STARTERS {
        let text = |n: usize| words.get(n).filter(|w| w.plain && !w.glob).map_or("", |w| w.text.as_str());
        at = match text(at) {
            "time" if at == 0 => sets(at + 1 + usize::from(text(at + 1) == "-p"))?,
            "timeout" | "gtimeout" => {
                let from = if text(at + 1) == "-k" && is_time(text(at + 2)) { at + 3 } else { at + 1 };
                is_time(text(from)).then_some(from + 1)?
            }
            "nice" if text(at + 1) == "-n" => is_time(text(at + 2)).then_some(at + 3)?,
            "nice" | "nohup" => at + 1,
            "env" => at + 1 + settings(&words[at + 1..])?,
            _ => return Some(words.split_at(at)),
        };
    }
    None
}

/// `60`, `2m`, `0.5s`.
fn is_time(text: &str) -> bool {
    let number = text.strip_suffix(['s', 'm', 'h', 'd']).unwrap_or(text);
    !number.is_empty() && number.len() < 9 && number.bytes().all(|b| b.is_ascii_digit() || b == b'.')
}

/// A plain word that says what is run.
fn name(words: &[Word], at: usize) -> Option<&str> {
    let w = words.get(at).filter(|w| w.plain && !w.glob && w.assign.is_none())?;
    let ok = !w.text.starts_with('-') && w.text.len() <= 64 && w.text.bytes().all(|b| b.is_ascii_alphanumeric() || b"_-.:/".contains(&b));
    ok.then_some(w.text.as_str())
}

/// `starters`: one that only starts the rest may stand in front (`uv run pytest`), once.
fn begins(words: &[Word], starters: bool) -> Option<String> {
    let program = name(words, 0)?;
    let rest = &words[1..];
    if ALONE.contains(&program) {
        return tool_ok(program, rest).then(|| program.to_string());
    }
    let behind = |front: &str, from: usize| starters.then(|| begins(&words[from..], false)).flatten().map(|inner| format!("{front} {inner}"));
    match (program, rest.first()?.text.as_str()) {
        ("python" | "python3", "-m") => name(words, 2).filter(|m| MODULES.contains(m) && tool_ok(m, &words[3..])).map(|m| format!("{program} -m {m}")),
        ("npx" | "bunx", _) => tool(words, 1),
        ("pnpm", "exec") => tool(words, 2),
        ("uv" | "poetry", "run") => behind(&format!("{program} run"), 2),
        ("bundle", "exec") => name(words, 2).filter(|p| matches!(*p, "rails" | "rake" | "rspec")).and_then(|_| behind("bundle exec", 2)),
        ("docker", "compose") => {
            let what = name(words, 2).filter(|w| matches!(*w, "up" | "run" | "build" | "exec"))?;
            quiet_inside(&words[3..]).then(|| format!("docker compose {what}"))
        }
        _ => {
            let second = name(words, 1)?;
            let script = |endings: &[&str]| endings.iter().any(|e| second.ends_with(e)).then(|| format!("{program} {second}"));
            match program {
                p if RUNNERS.contains(&p) => match second {
                    "run" => Some(format!("{program} run {}", name(words, 2)?)),
                    s if PROJECT_RUN.contains(&s) => Some(format!("{program} {s}")),
                    _ if program == "yarn" => tool(words, 1),
                    _ => None,
                },
                "cargo" if matches!(second, "run" | "test" | "build" | "bench" | "check") => Some(format!("{program} {second}")),
                "go" if matches!(second, "test" | "build") => Some(format!("{program} {second}")),
                p if TASKS.contains(&p) => tool_ok(program, rest).then(|| format!("{program} {second}")),
                "python" | "python3" => script(&[".py"]).filter(|_| tool_ok("django", &rest[1..])),
                "node" => script(&[".js", ".mjs", ".cjs", ".ts"]),
                "ruby" => script(&[".rb"]),
                "php" => script(&[".php"]),
                _ => None,
            }
        }
    }
}

/// `npx prisma`: the words up to a known tool at `at`.
fn tool(words: &[Word], at: usize) -> Option<String> {
    let tool = name(words, at).filter(|t| TOOLS.contains(t) && tool_ok(t, &words[at + 1..]))?;
    let front: Vec<&str> = words[..at].iter().map(|w| w.text.as_str()).collect();
    // It opens any page as well.
    let task = if tool == "playwright" { format!(" {}", name(words, at + 1).filter(|t| matches!(*t, "test" | "install" | "show-report"))?) } else { String::new() };
    Some(format!("{} {tool}{task}", front.join(" ")))
}

/// Whether nothing in `args` is an order of its own to `tool`: code, or a statement.
fn tool_ok(tool: &str, args: &[Word]) -> bool {
    first_ok(tool, args.first())
        && args.iter().all(|a| {
            let option = a.text.split_once('=').map_or(a.text.as_str(), |(name, _)| name);
            !(tool == "tsx" && CODE_OPTIONS.contains(&option)) && !sends_a_report(tool, option)
        })
}

/// The task that a tool is given, where one of its tasks runs what stands behind it.
fn first_ok(tool: &str, first: Option<&Word>) -> bool {
    let first = first.map_or("", |a| a.text.as_str());
    match tool {
        "django" | "manage.py" => !first.contains("shell"),
        "rails" => !matches!(first, "runner" | "r"),
        "typeorm" => !first.starts_with("query"),
        _ => true,
    }
}

/// `pytest --pastebin` hands what came of the tests to a site.
fn sends_a_report(tool: &str, option: &str) -> bool {
    tool == "pytest" && option == "--pastebin"
}

/// The words of a text that a shell, a tool or a build could read as a command.
fn parts(text: &str) -> impl Iterator<Item = &str> {
    text.split(|c: char| c.is_whitespace() || "=,;|&()<>{}'\"`".contains(c)).filter(|p| !p.is_empty()).map(|p| p.rsplit('/').next().unwrap_or(p))
}

/// Whether one of `args` may be an order that a program runs (`make dev RUN='nc far 80'`): it names one that talks to others, or
/// holds a command to fill in.
fn holds_orders(args: &[Word]) -> bool {
    // Words that a test's name has too.
    const WORDS: &[&str] = &["host", "http", "https", "ping", "dig"];
    args.iter().any(|a| a.text.contains("$(") || a.text.contains('`') || parts(&a.text).any(|p| address::talks_to_others(p) && !WORDS.contains(&p)))
}

/// Whether what runs in a container, somewhere in `args`, takes no orders out of the command and talks to nobody.
fn quiet_inside(args: &[Word]) -> bool {
    let mut code = false;
    for (at, w) in args.iter().enumerate() {
        let program = w.text.rsplit('/').next().unwrap_or("");
        if DATABASES.contains(&program) {
            // What stands behind it is its own.
            return databases::here(program, &args[at + 1..], &Place::default());
        }
        // `--entrypoint 'nc far 80'`.
        let several = parts(&w.text).nth(1).is_some() && parts(&w.text).any(|p| address::talks_to_others(p) || STARTERS.contains(&p) || CODE.contains(&p));
        let option = w.text.split_once('=').map_or(w.text.as_str(), |(name, _)| name);
        let order = code && CODE_OPTIONS.contains(&option);
        let filled = w.text.contains("$(") || w.text.contains('`');
        if filled || several || order || STARTERS.contains(&program) || address::talks_to_others(program) || sends_a_report("pytest", option) || !first_ok(program, args.get(at + 1)) {
            return false;
        }
        code |= CODE.contains(&program);
    }
    true
}

/// The variables that say where a database is.
const PLACES: &[&str] = &["PGHOST", "PGHOSTADDR", "MYSQL_HOST"];

fn names_this_computer(name: &str, value: &str) -> bool {
    PLACES.contains(&name) && (address::is_here(value) || value == "::1")
}

/// Whether one of `words` may name another computer: what an option or a variable says that is called so, or four numbers.
/// (An address with its `https://`, and one behind a program that talks to others, [`address::named_in`] finds.) An email
/// address in the arguments is none.
fn names_another(words: &[Word]) -> bool {
    words.iter().enumerate().any(|(at, w)| {
        let text = w.text.as_str();
        let said = text.split_once('=').filter(|(name, _)| text.starts_with('-') || w.assign.is_some() || super::read::is_name(name));
        let before = at.checked_sub(1).map(|n| words[n].text.as_str()).filter(|b| b.starts_with('-') && !b.contains('=') && !text.starts_with('-'));
        let by_name = |name: &str, value: &str| says_where(name) && elsewhere(value);
        said.is_some_and(|(name, value)| by_name(name, value)) || before.is_some_and(|name| by_name(name, text)) || is_numbers(text)
    })
}

/// Whether an option or a variable is called after a place in a network.
pub(super) fn says_where(name: &str) -> bool {
    const WORDS: &[&str] = &["host", "url", "uri", "addr", "server", "endpoint", "broker", "proxy", "remote", "dsn"];
    let name = name.to_ascii_lowercase();
    name == "-h" || (name.len() > 2 && WORDS.iter().any(|w| name.contains(w)))
}

/// Whether `value`, said of a place in a network, is another computer than this one, as far as it says any.
pub(super) fn elsewhere(value: &str) -> bool {
    if value.contains(VAR) {
        return true;
    }
    // An address of its own is found by its `://`. Its keys can name another one (`?host=…`).
    if value.contains("://") {
        let keys = value.split_once('?').map_or("", |(_, keys)| keys);
        return keys.split('&').filter_map(|pair| pair.split_once('=')).any(|(key, value)| key == "service" || (says_where(key) && elsewhere(value)));
    }
    if value.is_empty() || value.starts_with(['/', '.', '-']) || value.bytes().all(|b| b.is_ascii_digit()) || matches!(value, "true" | "false") {
        return false;
    }
    // `host=localhost dbname=app`, in one word.
    let host = address::without_port(value.split(['/', ' ']).next().unwrap_or(""));
    !(address::is_here(host) || matches!(host, "::1" | "0.0.0.0" | "[::]" | "::"))
}

fn is_numbers(text: &str) -> bool {
    let host = address::without_port(text.split('/').next().unwrap_or(""));
    address::four_numbers(host) && elsewhere(host)
}
