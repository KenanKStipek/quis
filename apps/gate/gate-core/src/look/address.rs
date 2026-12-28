//! Which computer an address names, read as strictly as the strictest of the programs that get it.

/// Whether `host` is this computer: `localhost`, `[::1]`, or four numbers beginning with 127. (`127.*` as a
/// pattern would let in `127.0.0.1.evil.example`.)
pub(super) fn is_here(host: &str) -> bool {
    host == "localhost" || host == "[::1]" || (host.starts_with("127.") && four_numbers(host))
}

pub(super) fn four_numbers(host: &str) -> bool {
    let mut parts = 0;
    host.split('.').all(|p| {
        parts += 1;
        (1..=3).contains(&p.len()) && p.bytes().all(|b| b.is_ascii_digit()) && (p == "0" || !p.starts_with('0')) && p.parse::<u16>().is_ok_and(|n| n < 256)
    }) && parts == 4
}

/// A host's name as every program reads it the same.
pub(super) fn is_host(host: &str) -> bool {
    host == "[::1]"
        || (!host.is_empty()
            && host.len() <= 253
            && !host.starts_with(['-', '.'])
            && host.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_')))
}

/// `HOST`, `HOST:PORT` in small letters, without the port.
fn host_of(place: &str) -> Option<String> {
    let host = match place.rfind(':').filter(|_| !place.ends_with(']')) {
        Some(at) => {
            let port = &place[at + 1..];
            ((1..=5).contains(&port.len()) && port.bytes().all(|b| b.is_ascii_digit())).then_some(&place[..at])?
        }
        None => place,
    };
    is_host(host).then(|| host.to_ascii_lowercase())
}

/// The host of a web address: `http(s)://HOST[:PORT]`, then its end or a `/`. No user, nothing that curl would
/// unfold (`{a,b}`), no variable before the path.
pub(super) fn web(url: &str) -> Option<String> {
    let rest = url.strip_prefix("http://").or_else(|| url.strip_prefix("https://"))?;
    let end = rest.find('/').unwrap_or(rest.len());
    // A path holds no `\`, which some programs read as a `/`.
    (!rest.contains('\\') && !rest.contains(char::is_whitespace)).then_some(())?;
    host_of(&rest[..end])
}

/// The host of a database's address, `SCHEME://[USER[:PASSWORD]@]HOST[:PORT][/NAME][?KEY=VALUE&…]`, with only
/// settings that change nothing about where it goes. No host: the socket on this computer.
pub(super) fn database(url: &str, schemes: &[&str]) -> Option<String> {
    let rest = schemes.iter().find_map(|s| url.strip_prefix(s)?.strip_prefix("://"))?;
    let end = rest.find(['/', '?']).unwrap_or(rest.len());
    let (place, behind) = rest.split_at(end);
    let host = match place.split_once('@') {
        Some((user, host)) => {
            // More than one `@`, or a character with a meaning of its own: the programs differ on where the host begins.
            let plain = |b: u8| b.is_ascii_alphanumeric() || b"-._~%!$&'()*+;=:".contains(&b);
            (user.bytes().all(plain) && !host.contains('@')).then_some(host)?
        }
        None => place,
    };
    let (name, keys) = behind.split_once('?').unwrap_or((behind, ""));
    let name = name.strip_prefix('/').unwrap_or(name);
    let harmless = |pair: &str| {
        pair.split_once('=').is_some_and(|(key, value)| matches!(key, "sslmode" | "connect_timeout" | "application_name" | "authSource" | "directConnection") && is_plain(value))
    };
    if !(name.is_empty() || is_plain(name)) || !(keys.is_empty() || keys.split('&').all(harmless)) {
        return None;
    }
    if host.is_empty() { Some("localhost".into()) } else { host_of(host) }
}

/// Letters, digits and `_ - .`: a name that no program reads as anything else.
pub(super) fn is_plain(text: &str) -> bool {
    !text.is_empty() && !text.starts_with('-') && text.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

/// Programs whose arguments name a computer without a scheme in front.
const NETWORK: &[&str] = &[
    "curl", "wget", "nc", "ncat", "netcat", "socat", "ssh", "scp", "sftp", "rsync", "ftp", "tftp", "lftp", "telnet", "http", "https", "xh", "dig",
    "nslookup", "host", "ping", "mongosh",
];
/// A database's programs: what follows `-h` is a computer, whatever it is called, and what stands alone is a database.
const DATABASES: &[&str] = &["psql", "mysql", "mariadb", "redis-cli", "pg_dump", "pg_restore", "createdb", "dropdb", "mysqldump", "mysqladmin"];
/// What a file's name ends in and no address does.
const FILES: &[&str] = &[
    "txt", "json", "js", "mjs", "ts", "tsx", "env", "pem", "key", "log", "yml", "yaml", "toml", "csv", "html", "png", "jpg", "gz", "tar", "sql", "conf",
    "cfg", "ini", "xml", "crt", "bak", "db", "out", "tmp", "tgz", "bz2", "xz", "zst", "7z", "rar", "dump", "jsonl", "tsv", "jsx", "cjs", "css", "scss", "svg",
    "gif", "jpeg", "webp", "pdf", "docx", "xlsx", "rb", "go", "java", "kt", "swift", "php", "cpp", "ipynb", "jar", "war", "wasm", "deb", "rpm", "bin", "iso", "img", "lock",
    "sqlite", "sqlite3", "p12", "pfx", "cer", "der", "tfvars", "tfstate", "plist", "diff", "patch",
];
/// The same, and there are addresses that end so too: `bun.sh`, `myapp.local`.
const BOTH: &[&str] = &["sh", "py", "rs", "pl", "tf", "md", "zip", "pub", "local"];
/// Options of `curl` whose word is a file, or data.
const FILE_OPTIONS: &[&str] = &["-o", "-T", "-K", "-d", "-F", "--output", "--upload-file", "--config", "--data", "--data-binary", "--form"];

/// Whether `program` talks to other computers as they are named to it.
pub(super) fn talks_to_others(program: &str) -> bool {
    NETWORK.contains(&program) || DATABASES.contains(&program)
}

/// Every other computer `command` seems to name, as far as a plain look over the text finds them, in order. For a
/// person to read, and to tell a command that names one from a command that names none.
pub(super) fn named_in(command: &str, hosts: &mut Vec<String>) {
    let mut found = |host: &str| {
        let host = shown(host);
        if !host.is_empty() && !is_here(&host) && hosts.len() < super::MAX_HOSTS && !hosts.contains(&host) {
            hosts.push(host);
        }
        true
    };
    let ends = |c: char| c.is_whitespace() || c.is_control() || "/?#\\'\"`<>|;&()$".contains(c);
    // The program in this part of the command that takes a bare address; the word before; and whether it has named one.
    let mut program = "";
    let mut before = "";
    let mut named = false;
    for word in command.split_inclusive(|c: char| c.is_whitespace() || ";|&()<>".contains(c)) {
        let bare = word.trim_matches(|c: char| c.is_whitespace() || ";|&()<>'\"`".contains(c));
        let mut rest = word;
        let mut schemes = false;
        while let Some(at) = rest.find("://") {
            rest = &rest[at + 3..];
            schemes = true;
            let end = rest.find(ends).unwrap_or(rest.len());
            // A database's address may name several.
            let places = rest[..end].rsplit('@').next().unwrap_or("");
            places.split(',').for_each(|place| named |= found(without_port(place)));
        }
        for device in ["/dev/tcp/", "/dev/udp/"] {
            if let Some((_, rest)) = word.split_once(device) {
                found(&rest[..rest.find(ends).unwrap_or(rest.len())]);
            }
        }
        if !program.is_empty() && !schemes {
            let database = DATABASES.contains(&program);
            // Half of a text in quotes is no name.
            let whole = word.matches(['\'', '"']).count() % 2 == 0;
            let said = Some(bare).filter(|b| (database || program == "mongosh") && whole && matches!(before, "-h" | "--host") && is_host(b)).or_else(|| ["host=", "hostaddr="].iter().find_map(|k| bare.strip_prefix(k)).filter(|b| database && is_host(b)));
            let option = bare.starts_with("-h") || bare.starts_with("--host=");
            let host = said.or_else(|| maybe_address(bare).filter(|host| (!database || option) && !is_no_address(host, bare, program, before, named)));
            if let Some(host) = host {
                named |= found(host);
            }
        }
        let name = bare.rsplit('/').next().unwrap_or(bare);
        if talks_to_others(name) {
            (program, named) = (name, false);
        }
        if !bare.is_empty() {
            before = bare;
        }
        if word.ends_with([';', '|', '&', '\n', '(', ')']) {
            program = "";
        }
    }
}

/// Whether `host`, read out of `word`, is no address where it could be one: a file's name (`deploy.sh`), or a script's words.
fn is_no_address(host: &str, word: &str, program: &str, before: &str, named: bool) -> bool {
    let behind = &word[word.rfind(host).map_or(word.len(), |at| at + host.len())..];
    // `db.users.find()`, beside `db.example.com/app`.
    if program == "mongosh" {
        return !behind.starts_with(['/', ':']);
    }
    let both = host.rsplit('.').next().is_some_and(|last| BOTH.contains(&last));
    // `evil.sh:/x`, `evil.sh/x`, `jane@evil.sh`.
    if !both || word.contains('@') || behind.starts_with(':') || (behind.starts_with('/') && !matches!(program, "scp" | "rsync")) {
        return false;
    }
    // What stands behind the host of `ssh` runs there.
    match program {
        "scp" | "rsync" => true,
        "ssh" => named,
        "curl" => FILE_OPTIONS.contains(&before),
        "wget" => matches!(before, "-O" | "--output-document" | "-o"),
        _ => false,
    }
}

/// `user@host.tld:path` or `host.tld`, where it can be told from a file's name by itself.
pub(super) fn bare_address(word: &str) -> Option<&str> {
    let file = |host: &str| matches!(host.rsplit('.').next(), Some("md" | "zip" | "pub" | "local")) && !word.contains('@');
    maybe_address(word).filter(|host| !file(host))
}

fn maybe_address(word: &str) -> Option<&str> {
    let word = word.strip_prefix("--host=").or_else(|| word.strip_prefix("-h")).unwrap_or(word);
    let user = word.split_once('@').is_some_and(|(user, _)| is_plain(user));
    let host = word.rsplit('@').next()?;
    let host = host[..host.find([':', '/', '?', '\'', '"', '$']).unwrap_or(host.len())].trim_end_matches('.');
    let last = host.rsplit('.').next()?;
    let named = is_host(host) && (user || (host.contains('.') && !word.starts_with(['/', '.', '~', '-']) && !FILES.contains(&last)));
    named.then_some(host)
}

pub(super) fn without_port(place: &str) -> &str {
    match place.rsplit_once(':') {
        Some((host, port)) if port.bytes().all(|b| b.is_ascii_digit()) => host,
        _ => place,
    }
}

/// A host for a person to read: in small letters, each part that isn't plain ASCII as `xn--…`, so that no letter
/// that looks like another passes for it, and nothing else that isn't a host's own character.
fn shown(host: &str) -> String {
    let host: String = host.chars().take(253).flat_map(char::to_lowercase).collect();
    let parts = host.split('.').map(|part| {
        if part.is_ascii() { part.to_string() } else { format!("xn--{}", punycode(part)) }
    });
    let joined = parts.collect::<Vec<_>>().join(".");
    joined.chars().filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_' | '[' | ']' | ':' | '%')).collect()
}

/// RFC 3492, for one part of a name.
fn punycode(label: &str) -> String {
    let input: Vec<u32> = label.chars().map(u32::from).collect();
    let mut out: String = label.chars().filter(char::is_ascii).collect();
    let basic = out.len() as u32;
    let mut handled = basic;
    if basic > 0 {
        out.push('-');
    }
    let (mut n, mut delta, mut bias) = (128u32, 0u32, 72u32);
    while (handled as usize) < input.len() {
        let Some(&m) = input.iter().filter(|c| **c >= n).min() else { break };
        delta = delta.saturating_add((m - n).saturating_mul(handled + 1));
        n = m;
        for &c in &input {
            if c < n {
                delta = delta.saturating_add(1);
            }
            if c == n {
                let mut q = delta;
                for k in (36..).step_by(36) {
                    let t = if k <= bias { 1 } else { (k - bias).min(26) };
                    if q < t {
                        break;
                    }
                    out.push(digit(t + (q - t) % (36 - t)));
                    q = (q - t) / (36 - t);
                }
                out.push(digit(q));
                let mut d = if handled == basic { delta / 700 } else { delta / 2 };
                d += d / (handled + 1);
                let mut k = 0;
                while d > 455 {
                    d /= 35;
                    k += 36;
                }
                bias = k + 36 * d / (d + 38);
                delta = 0;
                handled += 1;
            }
        }
        delta = delta.saturating_add(1);
        n += 1;
    }
    out
}

fn digit(n: u32) -> char {
    char::from(if n < 26 { b'a' + n as u8 } else { b'0' + (n - 26) as u8 })
}
