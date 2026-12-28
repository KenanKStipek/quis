//! The clients of a database: `psql`, `mysql`, `mariadb` and `redis-cli`. They stay here when the one host they are
//! given is this computer (or none is) and all they are told stands in the command, in statements that quis knows. A
//! database has its own ways out: `COPY … TO PROGRAM`, `dblink`, a subscription, `CHANGE MASTER`, `MIGRATE`.

use super::address;
use super::programs::{Given, Inside, Kind, Options, Place};
use super::read::{Input, Word, VAR};

pub(super) fn client(name: &str, args: &[Word], place: &Place, to: &mut Vec<String>) -> bool {
    let known = match name {
        "redis-cli" => redis(args, place),
        "psql" => psql(args, place),
        _ => mysql(args, place),
    };
    let Some(host) = known else { return false };
    let service = place.inside == Some(Inside::Compose) && address::is_plain(&host) && !host.contains('.');
    if !address::is_here(&host) && !service && !to.contains(&host) {
        to.push(host);
    }
    true
}

/// The host of `-h`: a name as every program reads it, or a socket's folder on this computer.
fn host(value: &Word, place: &Place) -> Option<String> {
    let text = value.text.as_str();
    if text.starts_with('/') {
        return super::programs::file_ok(value, place).then(|| "localhost".into());
    }
    let text = if text == "::1" { "[::1]" } else { text };
    (!value.vars && address::is_host(text)).then(|| text.to_ascii_lowercase())
}

/// The one host of all that were named; none is this computer. Two different ones are a no.
fn one_host(hosts: Vec<String>) -> Option<String> {
    let mut hosts = hosts.into_iter();
    let first = hosts.next().unwrap_or_else(|| "localhost".into());
    hosts.all(|h| h == first).then_some(first)
}

/// The arguments of `options` called one of `names`.
fn values<'g>(given: &'g [Given], names: &'g [&str]) -> impl Iterator<Item = &'g Word> {
    given.iter().filter(|(o, _)| names.contains(&o.as_str())).filter_map(|(_, v)| v.as_ref())
}

/// What the client is told: by its options, else by the here-document it reads.
fn told<'g>(given: &'g [Given], names: &'g [&str], place: &'g Place) -> Option<Vec<&'g str>> {
    let mut all: Vec<&str> = values(given, names).map(|w| w.text.as_str()).collect();
    match place.input {
        Input::Nothing => {}
        Input::Text(text) if all.is_empty() => all.push(text),
        _ => return None,
    }
    (!all.is_empty()).then_some(all)
}

const TEXT: Option<Kind> = Some(Kind::Text);

fn psql(args: &[Word], place: &Place) -> Option<String> {
    let options = Options {
        letters: "AtqXxw1a",
        takes: &[('h', Kind::Text), ('p', Kind::Count), ('U', Kind::Text), ('d', Kind::Text), ('c', Kind::Text), ('F', Kind::Text)],
        long: &[
            ("--host", TEXT),
            ("--port", Some(Kind::Count)),
            ("--username", TEXT),
            ("--dbname", TEXT),
            ("--command", TEXT),
            ("--tuples-only", None),
            ("--no-align", None),
            ("--csv", None),
            ("--quiet", None),
            ("--no-psqlrc", None),
        ],
        number: false,
        front: false,
    };
    let (given, rest, _) = options.read(args, place)?;
    let mut hosts = Vec::new();
    for h in values(&given, &["-h", "--host"]) {
        hosts.push(host(h, place)?);
    }
    // `-d` and the first argument are a name, or an address with a host of its own; `host=… password=…` isn't read.
    for d in values(&given, &["-d", "--dbname"]).chain(rest.first().copied()) {
        if d.text.contains("://") {
            (!d.vars).then_some(())?;
            hosts.push(address::database(&d.text, &["postgresql", "postgres"])?);
        } else if !address::is_plain(&d.text) {
            return None;
        }
    }
    (rest.len() <= 2 && rest.get(1).is_none_or(|user| address::is_plain(&user.text))).then_some(())?;
    told(&given, &["-c", "--command"], place)?.iter().all(|sql| statements_ok(sql, false)).then_some(())?;
    one_host(hosts)
}

fn mysql(args: &[Word], place: &Place) -> Option<String> {
    let options = Options {
        letters: "NsBtv",
        takes: &[('h', Kind::Text), ('P', Kind::Count), ('u', Kind::Text), ('p', Kind::Glued), ('e', Kind::Text), ('D', Kind::Text), ('S', Kind::File)],
        long: &[
            ("--host", TEXT),
            ("--port", Some(Kind::Count)),
            ("--user", TEXT),
            ("--password", Some(Kind::Glued)),
            ("--execute", TEXT),
            ("--database", TEXT),
            ("--socket", Some(Kind::File)),
            ("--skip-column-names", None),
            ("--batch", None),
            ("--silent", None),
        ],
        number: false,
        front: false,
    };
    let (given, rest, _) = options.read(args, place)?;
    let mut hosts = Vec::new();
    for h in values(&given, &["-h", "--host"]) {
        hosts.push(host(h, place).filter(|_| !h.text.starts_with('/'))?);
    }
    (rest.len() <= 1).then_some(())?;
    values(&given, &["-D", "--database"]).chain(rest).all(|d| address::is_plain(&d.text)).then_some(())?;
    told(&given, &["-e", "--execute"], place)?.iter().all(|sql| statements_ok(sql, true)).then_some(())?;
    one_host(hosts)
}

/// Commands of redis that read and write keys of this database. Off: `MIGRATE`, `REPLICAOF`, `SLAVEOF`, `CONFIG`,
/// `EVAL`, `SCRIPT`, `MODULE`, `DEBUG`, `CLUSTER` and every other.
const REDIS: &[&str] = &[
    "ping", "get", "set", "setex", "setnx", "del", "exists", "keys", "scan", "ttl", "expire", "persist", "type", "info", "dbsize", "incr", "decr", "mget", "mset", "append", "strlen",
    "hget", "hset", "hgetall", "hdel", "hkeys", "hvals", "hlen", "hmget", "hexists", "lpush", "rpush", "lpop", "rpop", "lrange", "llen", "sadd", "srem", "smembers", "scard", "sismember",
    "zadd", "zrem", "zrange", "zscore", "zcard",
];

fn redis(args: &[Word], place: &Place) -> Option<String> {
    let options = Options {
        letters: "",
        takes: &[('h', Kind::Text), ('p', Kind::Count), ('a', Kind::Text), ('n', Kind::Count), ('u', Kind::Text)],
        long: &[("--raw", None), ("--no-auth-warning", None), ("--user", TEXT), ("--pass", TEXT)],
        number: false,
        front: true,
    };
    let (given, _, at) = options.read(args, place)?;
    // What it isn't told in its arguments it reads from its input.
    let command = args.get(at)?;
    let known = REDIS.contains(&command.text.to_ascii_lowercase().as_str());
    let all = args[at..].iter().all(|a| !a.glob && !a.loose);
    (known && all && place.input == &Input::Nothing).then_some(())?;
    let mut hosts = Vec::new();
    for h in values(&given, &["-h"]) {
        hosts.push(host(h, place).filter(|_| !h.text.starts_with('/'))?);
    }
    for url in values(&given, &["-u"]) {
        (!url.vars).then_some(())?;
        hosts.push(address::database(&url.text, &["redis"])?);
    }
    one_host(hosts)
}

// ---- What a lasting yes to such a program may cover -------------------------------------------------

/// Whether `name`, a program of a database's own, works with a database on this computer, and is told nothing in the command
/// that could lead elsewhere. Then a yes may last for it (`super::beginning`): it dumps, loads and changes what is here. A file
/// that it reads its orders from isn't looked into, as none is that `npm test` runs.
pub(super) fn here(name: &str, args: &[Word], place: &Place) -> bool {
    if args.iter().any(|a| a.vars || a.glob) {
        return false;
    }
    match name {
        "pg_dump" | "pg_restore" | "createdb" | "dropdb" | "psql" => postgres_here(name, args, place),
        "mysql" | "mysqldump" | "mysqladmin" => mysql_here(name, args, place),
        "mongosh" => mongosh_here(args, place),
        "redis-cli" => redis_here(args, place),
        _ => false,
    }
}

const FLAG: Option<Kind> = None;
const FILE: Option<Kind> = Some(Kind::File);
/// A flag that may have a word glued to it (`--lock-tables=false`).
const MAYBE: Option<Kind> = Some(Kind::Glued);

/// The options that several lists share.
type Long = &'static [(&'static str, Option<Kind>)];

fn read<'a>(args: &'a [Word], place: &Place, letters: &str, takes: &[(char, Kind)], long: &[Long]) -> Option<(Vec<Given>, Vec<&'a Word>)> {
    let long: Vec<_> = long.iter().flat_map(|l| l.iter().copied()).collect();
    let (given, rest, _) = Options { letters, takes, long: &long, number: false, front: false }.read(args, place)?;
    Some((given, rest))
}

fn all_here<'w>(hosts: impl Iterator<Item = &'w Word>, place: &Place) -> bool {
    hosts.into_iter().all(|h| host(h, place).is_some_and(|h| address::is_here(&h)))
}

const PG: Long = &[
    ("--host", TEXT), ("--port", TEXT), ("--username", TEXT), ("--dbname", TEXT), ("--no-password", FLAG), ("--password", FLAG), ("--verbose", FLAG), ("--maintenance-db", TEXT), ("--file", FILE),
    ("--jobs", TEXT), ("--schema", TEXT), ("--table", TEXT), ("--schema-only", FLAG), ("--data-only", FLAG), ("--clean", FLAG), ("--create", FLAG), ("--if-exists", FLAG), ("--no-owner", FLAG),
    ("--no-privileges", FLAG), ("--no-acl", FLAG), ("--no-comments", FLAG), ("--disable-triggers", FLAG), ("--section", TEXT), ("--encoding", TEXT), ("--format", TEXT), ("--single-transaction", FLAG),
];
const PG_DUMP: Long = &[
    ("--exclude-table", TEXT), ("--exclude-table-data", TEXT), ("--exclude-schema", TEXT), ("--compress", TEXT), ("--inserts", FLAG), ("--column-inserts", FLAG), ("--rows-per-insert", TEXT), ("--blobs", FLAG),
    ("--no-blobs", FLAG), ("--large-objects", FLAG), ("--quote-all-identifiers", FLAG), ("--on-conflict-do-nothing", FLAG), ("--no-tablespaces", FLAG), ("--extension", TEXT),
];
const PG_RESTORE: Long = &[("--list", FLAG), ("--use-list", FILE), ("--exit-on-error", FLAG), ("--index", TEXT), ("--function", TEXT), ("--no-tablespaces", FLAG), ("--no-data-for-failed-tables", FLAG)];
const PG_DB: Long = &[("--owner", TEXT), ("--template", TEXT), ("--locale", TEXT), ("--force", FLAG), ("--echo", FLAG), ("--interactive", FLAG)];
const PSQL: Long = &[
    ("--command", TEXT), ("--tuples-only", FLAG), ("--no-align", FLAG), ("--csv", FLAG), ("--quiet", FLAG), ("--no-psqlrc", FLAG), ("--list", FLAG), ("--set", TEXT), ("--echo-all", FLAG),
    ("--echo-errors", FLAG), ("--expanded", FLAG),
];

fn postgres_here(name: &str, args: &[Word], place: &Place) -> bool {
    use Kind::{Count, File, Text};
    const WHERE: [(char, Kind); 3] = [('h', Text), ('p', Text), ('U', Text)];
    let with = |more: &[(char, Kind)]| WHERE.iter().chain(more).copied().collect::<Vec<_>>();
    let (letters, takes, long) = match name {
        "pg_dump" => ("abBcCOsvwWx", with(&[('d', Text), ('f', File), ('F', Text), ('j', Count), ('n', Text), ('N', Text), ('t', Text), ('T', Text), ('e', Text), ('E', Text), ('Z', Text)]), PG_DUMP),
        "pg_restore" => ("acCeOlsvwWx1", with(&[('d', Text), ('f', File), ('F', Text), ('I', Text), ('j', Count), ('L', File), ('n', Text), ('N', Text), ('P', Text), ('t', Text), ('T', Text)]), PG_RESTORE),
        "psql" => ("AtqXxwW1abel", with(&[('d', Text), ('c', Text), ('f', File), ('F', Text), ('v', Text)]), PSQL),
        "createdb" => ("ewW", with(&[('D', Text), ('E', Text), ('l', Text), ('O', Text), ('T', Text)]), PG_DB),
        _ => ("efiwW", with(&[]), PG_DB),
    };
    let Some((given, rest)) = read(args, place, letters, &takes, &[PG, long]) else { return false };
    // What `pg_restore` reads is a file; elsewhere the first other argument is a database, and may say where it is.
    let (databases, others) = if name == "pg_restore" { rest.split_at(0) } else { rest.split_at(rest.len().min(1)) };
    let places = values(&given, &["-d", "--dbname", "--maintenance-db"]).chain(databases.iter().copied());
    let fits = all_here(values(&given, &["-h", "--host"]), place)
        && places.into_iter().all(|d| postgres_place(&d.text, place))
        && others.iter().all(|w| if name == "pg_restore" { super::programs::file_ok(w, place) } else { name == "createdb" || address::is_plain(&w.text) });
    if name != "psql" {
        // They read none of their orders from another program.
        return fits && (place.input == &Input::Nothing || (name == "pg_restore" && place.input != &Input::Piped));
    }
    let sets = values(&given, &["-v", "--set"]).all(|v| v.text.split_once('=').is_some_and(|(name, value)| super::read::is_name(name) && address::is_plain(value)));
    let told: Vec<&Word> = values(&given, &["-c", "--command"]).collect();
    let has = |names: &[&str]| given.iter().any(|(o, _)| names.contains(&o.as_str()));
    let harmless = told.iter().all(|t| statements_ok(&t.text, false) || shows(&t.text));
    let any = !told.is_empty() || has(&["-f", "--file", "-l", "--list"]) || place.input != &Input::Nothing;
    fits && sets && harmless && any && input_ok(place, false)
}

/// Whether what a client reads is a file, or orders that quis knows: not what another program hands it.
fn input_ok(place: &Place, mysql: bool) -> bool {
    match place.input {
        Input::Nothing | Input::Other => true,
        Input::Piped => false,
        Input::Text(text) => statements_ok(text, mysql),
    }
}

/// Where a database of postgres is: its name, an address, or `host=… dbname=…`.
fn postgres_place(text: &str, place: &Place) -> bool {
    if text.contains("://") {
        return address::database(text, &["postgresql", "postgres"]).is_some_and(|h| address::is_here(&h));
    }
    if !text.contains('=') {
        return address::is_plain(text);
    }
    !text.contains(['\'', '\\'])
        && text.split_whitespace().all(|pair| match pair.split_once('=') {
            Some(("host" | "hostaddr", value)) => all_here(std::iter::once(&Word { text: value.into(), ..Word::default() }), place),
            Some((key, value)) => matches!(key, "port" | "dbname" | "user" | "password" | "sslmode" | "connect_timeout" | "application_name") && !value.is_empty() && !(key == "dbname" && value.contains("://")),
            None => false,
        })
}

/// `\dt`, `\d+ users`: psql's own orders that only show what there is.
fn shows(order: &str) -> bool {
    let Some(order) = order.trim().strip_prefix('\\') else { return false };
    let (what, of) = order.split_once(' ').unwrap_or((order, ""));
    let what = what.trim_end_matches('+');
    let known = matches!(what, "l" | "x" | "z" | "timing" | "conninfo") || (what.starts_with('d') && what.len() <= 5 && what.bytes().all(|b| b.is_ascii_alphabetic()));
    known && of.bytes().all(|b| b.is_ascii_alphanumeric() || b" _.*?+-\"".contains(&b))
}

const MYSQL: Long = &[
    ("--host", TEXT), ("--port", TEXT), ("--user", TEXT), ("--password", MAYBE), ("--socket", FILE), ("--protocol", TEXT), ("--default-character-set", TEXT), ("--ssl-mode", TEXT), ("--verbose", FLAG),
    ("--silent", FLAG), ("--force", FLAG), ("--compress", FLAG),
];
const MYSQL_CLIENT: Long = &[("--execute", TEXT), ("--database", TEXT), ("--skip-column-names", FLAG), ("--batch", FLAG), ("--table", FLAG), ("--raw", FLAG), ("--comments", FLAG), ("--quick", FLAG)];
const MYSQLDUMP: Long = &[
    ("--databases", FLAG), ("--all-databases", FLAG), ("--tables", FLAG), ("--no-data", FLAG), ("--no-create-info", FLAG), ("--no-create-db", FLAG), ("--no-tablespaces", FLAG), ("--single-transaction", MAYBE),
    ("--quick", FLAG), ("--opt", FLAG), ("--routines", MAYBE), ("--triggers", MAYBE), ("--events", MAYBE), ("--skip-triggers", FLAG), ("--add-drop-table", MAYBE), ("--add-drop-database", FLAG), ("--add-locks", MAYBE),
    ("--skip-add-locks", FLAG), ("--lock-tables", MAYBE), ("--skip-lock-tables", FLAG), ("--column-statistics", MAYBE), ("--set-gtid-purged", TEXT), ("--ignore-table", TEXT), ("--where", TEXT), ("--hex-blob", FLAG),
    ("--compact", FLAG), ("--comments", FLAG), ("--skip-comments", FLAG), ("--extended-insert", MAYBE), ("--skip-extended-insert", FLAG), ("--complete-insert", FLAG), ("--result-file", FILE),
];
/// What `mysqladmin` is told that changes this server only.
const ADMIN: &[&str] = &["create", "drop", "ping", "status", "extended-status", "version", "variables", "processlist", "password", "flush-privileges", "flush-tables", "flush-hosts", "reload", "refresh", "shutdown"];

fn mysql_here(name: &str, args: &[Word], place: &Place) -> bool {
    use Kind::{Count, File, Glued, Text};
    const WHERE: [(char, Kind); 5] = [('h', Text), ('P', Count), ('u', Text), ('p', Glued), ('S', File)];
    let with = |more: &[(char, Kind)]| WHERE.iter().chain(more).copied().collect::<Vec<_>>();
    let (letters, takes, long) = match name {
        "mysql" => ("NsBtvfrqCA", with(&[('e', Text), ('D', Text)]), MYSQL_CLIENT),
        "mysqldump" => ("ABdntqREcCKlvf", with(&[('w', Text), ('r', File)]), MYSQLDUMP),
        _ => ("fsvC", with(&[]), &[] as Long),
    };
    let Some((given, rest)) = read(args, place, letters, &takes, &[MYSQL, long]) else { return false };
    let is_here = all_here(values(&given, &["-h", "--host"]), place);
    match name {
        "mysqladmin" => is_here && place.input == &Input::Nothing && rest.first().is_some_and(|w| ADMIN.contains(&w.text.as_str())),
        "mysqldump" => is_here && place.input == &Input::Nothing && rest.iter().all(|w| address::is_plain(&w.text)),
        _ => {
            let told: Vec<&Word> = values(&given, &["-e", "--execute"]).collect();
            let named = values(&given, &["-D", "--database"]).chain(rest).all(|d| address::is_plain(&d.text));
            is_here && named && told.iter().all(|t| statements_ok(&t.text, true)) && (!told.is_empty() || place.input != &Input::Nothing) && input_ok(place, true)
        }
    }
}

const MONGOSH: Long = &[
    ("--host", TEXT), ("--port", TEXT), ("--username", TEXT), ("--password", TEXT), ("--authenticationDatabase", TEXT), ("--authenticationMechanism", TEXT), ("--quiet", FLAG), ("--norc", FLAG), ("--json", MAYBE),
    ("--eval", TEXT), ("--file", FILE),
];

fn mongosh_here(args: &[Word], place: &Place) -> bool {
    let Some((given, rest)) = read(args, place, "", &[('u', Kind::Text), ('p', Kind::Text), ('f', Kind::File)], &[MONGOSH]) else { return false };
    let (files, places): (Vec<&Word>, Vec<&Word>) = rest.into_iter().partition(|w| w.text.ends_with(".js") && !w.text.contains("://"));
    let is_place = |w: &&Word| {
        if w.text.contains("://") {
            address::database(&w.text, &["mongodb"]).is_some_and(|h| address::is_here(&h))
        } else {
            // With a dot or a slash in it, it is a computer.
            address::is_plain(&w.text) && !w.text.contains('.')
        }
    };
    let told: Vec<&Word> = values(&given, &["--eval"]).collect();
    let any = !told.is_empty() || !files.is_empty() || given.iter().any(|(o, _)| matches!(o.as_str(), "-f" | "--file"));
    all_here(values(&given, &["--host"]), place)
        && places.len() <= 1
        && places.iter().all(is_place)
        && files.iter().all(|f| super::programs::file_ok(f, place))
        && told.iter().all(|t| mongo_ok(&t.text))
        && any
        && place.input == &Input::Nothing
}

/// What a script for a database of mongo's may call. mongosh runs JavaScript, with everything that node has: so each call is
/// one of these, by its plain name.
const MONGO: &[&str] = &[
    "find", "findOne", "limit", "skip", "sort", "pretty", "toArray", "count", "countDocuments", "estimatedDocumentCount", "distinct", "aggregate", "explain", "stats", "version", "serverStatus", "hello", "getName",
    "getCollection", "getCollectionNames", "getCollectionInfos", "createCollection", "getSiblingDB", "getIndexes", "createIndex", "dropIndex", "dropIndexes", "insertOne", "insertMany", "updateOne", "updateMany",
    "replaceOne", "deleteOne", "deleteMany", "drop", "dropDatabase", "renameCollection", "createUser", "updateUser", "dropUser", "getUser", "getUsers", "changeUserPassword", "grantRolesToUser", "stringify", "print",
    "printjson", "ObjectId", "ISODate", "Date", "NumberInt", "NumberLong", "forEach", "size", "hasNext", "next",
];
/// The names that stand alone.
const MONGO_WORDS: &[&str] = &["db", "print", "printjson", "ObjectId", "ISODate", "Date", "NumberInt", "NumberLong", "JSON", "new", "true", "false", "null"];

fn mongo_ok(script: &str) -> bool {
    #[derive(PartialEq, Clone, Copy)]
    enum Last {
        /// Where a value may begin.
        Open,
        /// A name that may be called, one that may not, a value.
        Calls,
        Value,
    }
    let s = script.as_bytes();
    let (mut i, mut last, mut dot) = (0, Last::Open, false);
    while let Some(&b) = s.get(i) {
        match b {
            b' ' | b'\t' | b'\n' => i += 1,
            b'\'' | b'"' => {
                let Some(len) = s[i + 1..].iter().position(|c| *c == b) else { return false };
                if s[i + 1..i + 1 + len].contains(&b'\\') {
                    return false;
                }
                i += len + 2;
                (last, dot) = (Last::Value, false);
            }
            b'0'..=b'9' => {
                i += s[i..].iter().take_while(|b| b.is_ascii_alphanumeric()).count();
                (last, dot) = (Last::Value, false);
            }
            b'a'..=b'z' | b'A'..=b'Z' | b'_' | b'$' => {
                let len = s[i..].iter().take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'$')).count();
                let name = &script[i..i + len];
                i += len;
                let behind = script[i..].trim_start();
                let calls = MONGO.contains(&name) || (matches!(name, "runCommand" | "adminCommand") && dot && pings(behind));
                let key = !dot && behind.starts_with(':');
                if !(dot || key || MONGO_WORDS.contains(&name)) {
                    return false;
                }
                last = if name == "new" && !dot { Last::Open } else if calls { Last::Calls } else { Last::Value };
                dot = false;
            }
            b'(' if last != Last::Value => (last, i) = (Last::Open, i + 1),
            // Not an index: that could be any name, put together.
            b'[' if last == Last::Open => i += 1,
            b')' | b']' | b'}' => (last, dot, i) = (Last::Value, false, i + 1),
            b'.' => (dot, i) = (true, i + 1),
            b'{' | b',' | b':' | b';' | b'-' | b'+' | b'<' | b'>' | b'!' | b'|' | b'&' | b'*' => (last, dot, i) = (Last::Open, false, i + 1),
            _ => return false,
        }
    }
    true
}

/// `('ping')`, `({ping: 1})`.
fn pings(call: &str) -> bool {
    let call: String = call.chars().filter(|c| !c.is_whitespace() && !matches!(c, '\'' | '"')).take(8).collect();
    call.starts_with("(ping)") || call.starts_with("({ping:")
}

/// More of redis's commands that change or show this server alone. Off, as above: what hands keys or itself to another one.
const REDIS_HERE: &[&str] = &[
    "flushall", "flushdb", "monitor", "client", "memory", "object", "select", "save", "bgsave", "lastsave", "time", "echo", "command", "latency", "slowlog", "rename", "copy", "move", "getset", "getdel", "getex",
    "incrby", "decrby", "hincrby", "hsetnx", "hscan", "sscan", "zscan", "zrangebyscore", "zrevrange", "zcount", "zincrby", "sunion", "sinter", "sdiff", "spop", "ltrim", "lrem", "lindex", "xadd", "xrange", "xlen",
    "xread", "xinfo", "publish", "pttl", "pexpire", "unlink", "touch", "dump", "randomkey",
];

fn redis_here(args: &[Word], place: &Place) -> bool {
    let options = Options {
        letters: "",
        takes: &[('h', Kind::Text), ('p', Kind::Count), ('a', Kind::Text), ('n', Kind::Count), ('u', Kind::Text)],
        long: &[
            ("--raw", FLAG), ("--no-raw", FLAG), ("--csv", FLAG), ("--no-auth-warning", FLAG), ("--user", TEXT), ("--pass", TEXT), ("--scan", FLAG), ("--pattern", TEXT), ("--count", TEXT), ("--bigkeys", FLAG),
            ("--memkeys", FLAG), ("--stat", FLAG), ("--latency", FLAG),
        ],
        number: false,
        front: true,
    };
    let Some((given, _, at)) = options.read(args, place) else { return false };
    let command = args.get(at).map(|c| c.text.to_ascii_lowercase());
    let known = match &command {
        Some(command) => REDIS.contains(&command.as_str()) || REDIS_HERE.contains(&command.as_str()),
        None => given.iter().any(|(o, _)| matches!(o.as_str(), "--scan" | "--bigkeys" | "--memkeys" | "--stat" | "--latency")),
    };
    known
        && place.input == &Input::Nothing
        && all_here(values(&given, &["-h"]), place)
        && values(&given, &["-u"]).all(|url| address::database(&url.text, &["redis"]).is_some_and(|h| address::is_here(&h)))
}

/// How a statement may begin; behind the second group, what is made or changed.
const BEGINS: &[&str] = &["select", "insert", "update", "delete", "show", "explain", "use", "set", "begin", "commit", "rollback", "grant"];
const CHANGES: &[&str] = &["create", "alter", "drop", "truncate"];
const THINGS: &[&str] = &["table", "index", "database", "schema", "view", "user", "role", "sequence", "type"];
/// Words beside them that don't say what it is.
const BETWEEN: &[&str] = &["or", "replace", "temp", "temporary", "unique", "if", "not", "exists"];
/// A word that has no place in a statement that stays here.
const AWAY: &[&str] = &[
    "program", "outfile", "dumpfile", "dblink", "lo_export", "load_file", "federated", "connection", "server", "mapping", "subscription", "global", "persist", "uescape",
    "master_host", "source_host",
];
/// What may stand before a `(` beside the name of a table: the harmless functions, and the words that take a list.
const CALLS: &[&str] = &[
    "count", "sum", "min", "max", "avg", "round", "abs", "coalesce", "nullif", "ifnull", "if", "greatest", "least", "now", "current_timestamp", "date", "date_trunc", "extract", "to_char",
    "date_format", "from_unixtime", "unix_timestamp", "interval", "lower", "upper", "length", "char_length", "trim", "ltrim", "rtrim", "substr", "substring", "left", "right", "replace",
    "concat", "concat_ws", "group_concat", "string_agg", "array_agg", "json_agg", "json_build_object", "jsonb_build_object", "md5", "sha1", "sha2", "sha256", "encode", "decode", "digest",
    "crypt", "gen_salt", "hmac", "gen_random_uuid", "uuid", "uuid_generate_v4", "random", "cast", "row_number", "rank", "over", "pg_size_pretty", "pg_database_size",
    "pg_total_relation_size", "version", "database", "current_database", "user", "current_user", "password", "nextval", "currval", "setval", "last_insert_id",
    "values", "in", "and", "or", "not", "on", "using", "as", "where", "when", "then", "else", "by", "select", "from", "join", "exists", "any", "all", "key", "check", "unique", "default", "set",
    "with", "grant", "to", "like", "having", "limit", "union", "between", "is", "returning", "filter", "distinct", "case",
    "varchar", "char", "character", "varying", "decimal", "numeric", "int", "integer", "bigint", "smallint", "tinyint", "float", "double", "timestamp", "timestamptz", "time", "datetime",
    "binary", "varbinary", "bit", "enum", "text", "blob",
];
/// What stands before the name of a table that a list of columns follows.
const TABLES: &[&str] = &["into", "table", "exists", "references", "index", "view", "key"];

/// Whether each statement of `sql` begins as one that quis knows, calls nothing else, and has no word that leads
/// elsewhere. Read so that both databases read it the same: no `\`, no comment, no `$` outside a text.
fn statements_ok(sql: &str, mysql: bool) -> bool {
    if sql.contains(['\\', VAR]) {
        return false;
    }
    // mysql takes these for its own orders where a line begins with one.
    const OWN: &[&str] = &["system", "source", "pager", "tee", "edit", "delimiter", "connect", "prompt", "charset", "nopager", "notee", "resetconnection"];
    let first_word = |line: &str| line.trim_start().split(|c: char| !c.is_ascii_alphanumeric() && c != '_').next().unwrap_or("").to_ascii_lowercase();
    if mysql && sql.lines().any(|line| OWN.contains(&first_word(line).as_str())) {
        return false;
    }
    let s = sql.as_bytes();
    let mut i = 0;
    // The statement's words so far, small, a name with dots as one; and the one right before here.
    let mut words: Vec<String> = Vec::new();
    let mut named: Option<String> = None;
    loop {
        let Some(&b) = s.get(i) else { return begins_ok(&words) };
        match b {
            b';' => {
                if !begins_ok(&words) {
                    return false;
                }
                words.clear();
                named = None;
                i += 1;
            }
            b'\'' | b'"' | b'`' => {
                let Some(len) = s[i + 1..].iter().position(|c| *c == b) else { return false };
                let text = &sql[i + 1..i + 1 + len];
                i += len + 2;
                // `''` is a quote in the text: two texts to this reader, one to the database, none of them read on.
                if b != b'\'' {
                    let name = text.to_ascii_lowercase();
                    if AWAY.iter().any(|w| name.contains(w)) {
                        return false;
                    }
                    words.push(name.clone());
                    named = Some(name);
                } else {
                    named = None;
                }
            }
            b'a'..=b'z' | b'A'..=b'Z' | b'_' => {
                let len = s[i..].iter().take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.')).count();
                let word = sql[i..i + len].to_ascii_lowercase();
                if word.split('.').any(|w| AWAY.contains(&w)) {
                    return false;
                }
                words.push(word.clone());
                named = Some(word);
                i += len;
            }
            b'(' => {
                if let Some(name) = named.take() {
                    let last = name.rsplit('.').next().unwrap_or("");
                    let before = words.len().checked_sub(2).map_or("", |n| words[n].as_str());
                    // `CREATE INDEX i ON t (…)`; anywhere else a condition with a call of its own follows `ON`.
                    let indexed = before == "on" && words.iter().any(|w| w == "index") && !words.iter().any(|w| w == "select" || w == "as");
                    if !CALLS.contains(&last) && !TABLES.contains(&before) && !indexed {
                        return false;
                    }
                }
                i += 1;
            }
            b' ' | b'\t' | b'\n' => i += 1,
            b'-' if s.get(i + 1) == Some(&b'-') => return false,
            b'/' if s.get(i + 1) == Some(&b'*') => return false,
            b'0'..=b'9' | b',' | b')' | b'*' | b'=' | b'<' | b'>' | b'!' | b'+' | b'-' | b'/' | b'%' | b'.' | b':' | b'@' | b'[' | b']' | b'|' | b'~' | b'?' => {
                named = None;
                i += 1;
            }
            _ => return false,
        }
    }
}

fn begins_ok(words: &[String]) -> bool {
    let Some(first) = words.first() else { return true };
    if BEGINS.contains(&first.as_str()) {
        return true;
    }
    CHANGES.contains(&first.as_str()) && words[1..].iter().find(|w| !BETWEEN.contains(&w.as_str())).is_some_and(|w| THINGS.contains(&w.as_str()))
}
