//! Which names name a password, and what can be one: the word lists and the shapes behind [`super::detect`].

use std::borrow::Cow;

use aho_corasick::AhoCorasick;
use once_cell::sync::Lazy;

use super::Kind;

/// Where a value stands. What counts as a password depends on what else is written there.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Place {
    /// `DB_PASSWORD=…`: anything but a reference or a placeholder.
    Env,
    /// `password: …`
    Colon,
    /// `password = …`
    Equals,
    /// `password=…&`, `password=… dbname=…`
    Query,
    /// `--password …`
    Option,
    /// `curl -u jane:…`: nothing but a password stands there.
    Credential,
    /// In quotes.
    Quoted,
    /// After "is", or alone in a cell or on a line.
    Said,
    /// Right after the word: "password Winter-2026!".
    Beside,
}

/// A name's last word that names a password whatever stands before it (`DBPASSWORD`, `Datenbankpasswort`).
const ENDS: &[&str] = &["password", "passwd", "passwort", "kennwort", "wachtwoord", "paswoord", "lösenord", "losenord", "adgangskode", "passord", "passphrase", "passcode"];
/// The same words with an article at their end, their plurals, and those too short to look for at the end of others.
const WORDS: &[&str] = &[
    "passwords", "passwörter", "passcodes", "passphrases", "lösenordet", "passordet", "adgangskoden", "contraseña", "contraseñas", "contrasena", "senha", "senhas", "parola",
    "parole", "parolă", "hasło", "hasła", "haslo", "heslo", "hesla", "salasana", "jelszó", "jelszo", "пароль", "пароли", "şifre", "şifresi", "κωδικός", "κωδικος", "lozinka",
    "pwd", "pw", "passwrd", "requirepass", "clave", "mdp", "userpassword", "passwortes", "kennwörter", "wachtwoorden", "salasanat", "пароля", "passw", "pasword", "passowrd", "passwrod", "sandi", "parool", "mật khẩu", "kata sandi", "kode sandi",
];
/// The words of other scripts, as they stand at the end of a name.
const OTHER_SCRIPTS: &[&str] = &[
    "密码", "密碼", "口令", "パスワード", "パスコード", "비밀번호", "패스워드", "암호", "كلمة المرور", "كلمة السر", "كلمة مرور", "رمز المرور", "סיסמה", "סיסמא", "पासवर्ड", "कूटशब्द",
];
/// Those for a PIN.
const OTHER_PINS: &[&str] = &["暗証番号", "الرقم السري", "קוד סודי", "पिन"];
/// What may stand after the word in a name: `password2`, `DB_PASSWORD_PROD`, `passwordConfirmation`.
const AFTER: &[&str] = &[
    "confirmation", "confirm", "confirmed", "repeat", "again", "new", "old", "current", "prod", "production", "dev", "development", "staging", "stage", "test", "testing", "local",
    "live", "demo", "plain", "plaintext", "value", "raw", "default",
];
/// What makes a name of something else than a password: a question, an action, a text of a form, a hash.
const NOT_BEFORE: &[&str] = &[
    "ask", "forgot", "forgotten", "reset", "show", "hide", "toggle", "change", "update", "is", "has", "no", "need", "needs", "require", "requires", "required", "allow", "disable",
    "enable", "enabled", "invalid", "wrong", "incorrect", "bad", "missing", "empty", "error", "err", "label", "placeholder", "title", "button", "message", "msg", "hint", "hash",
    "hashed", "encrypted", "encoded", "crypted", "enc", "check", "validate", "max", "min", "get", "generate", "random", "weak", "expired", "without", "type", "input", "field",
];
/// What makes "pass" a step of a program or a ticket.
const PASSES: &[&str] = &[
    "render", "compute", "shadow", "depth", "lighting", "bloom", "blur", "post", "shader", "compiler", "optimization", "first", "second", "third", "final", "last", "next", "single", "forward", "backward", "boarding", "season", "bus", "day",
    "train", "ski", "hall", "mountain", "rail",
];
/// Whose or what for a PIN is.
const PIN_BEFORE: &[&str] = &[
    "card", "my", "sim", "user", "atm", "access", "security", "door", "unlock", "parental", "device", "bank", "banking", "login", "admin", "new", "old", "current", "confirm",
    "wifi", "voicemail", "debit", "credit", "account", "phone", "customer", "employee", "house", "alarm", "gate", "safe", "karten", "default", "e", "transaction", "pairing", "bluetooth",
    "mobile",
];

/// The words of a name, in small letters: `smtpPassword` and `SMTP_PASSWORD` are both `smtp`, `password`.
pub(crate) fn parts(name: &str) -> Vec<String> {
    let mut words: Vec<String> = Vec::new();
    for piece in name.split(['_', '-', '.', '$']).filter(|piece| !piece.is_empty()) {
        let mut word = String::new();
        let mut before = ' ';
        let mut chars = piece.chars().peekable();
        while let Some(c) = chars.next() {
            let starts = (c.is_uppercase() && (before.is_lowercase() || before.is_ascii_digit() || (before.is_uppercase() && chars.peek().is_some_and(|n| n.is_lowercase()))))
                || (c.is_ascii_digit() && !before.is_ascii_digit());
            if starts && !word.is_empty() {
                words.push(std::mem::take(&mut word));
            }
            word.extend(c.to_lowercase());
            before = c;
        }
        words.push(word);
    }
    words
}

/// Takes off what may stand after the word in a name: `_PROD`, `2`.
pub(crate) fn trim_suffixes(words: &mut Vec<String>) {
    while words.last().is_some_and(|w| words.len() > 1 && (w.bytes().all(|b| b.is_ascii_digit()) || AFTER.contains(&w.as_str()))) {
        words.pop();
    }
}

/// What `name` names, if that is a password; `before` is the text it follows ("mot de passe" is three words).
/// `own`: a colon or an equals sign follows it.
pub(super) fn names(name: &str, before: &str, own: bool) -> Option<Kind> {
    let mut words = parts(name);
    // `/usr/bin/passwd`, but `user/password`
    if before.ends_with('/') && !pair(before) {
        return None;
    }
    // `pw32`
    if words.last().is_some_and(|w| w.len() > 1 && w.bytes().all(|b| b.is_ascii_digit())) && words.len() == 2 && words[0].len() < 5 {
        return None;
    }
    trim_suffixes(&mut words);
    // `passWord`, `pass_phrase`, `pin_code`, `PIN-Number`
    if let [.., first, second] = words.as_slice() {
        let joined = match (first.as_str(), second.as_str()) {
            ("pass", "word" | "phrase" | "code" | "wd") => Some(format!("pass{second}")),
            ("pin", "code" | "number" | "nummer") => Some("pin".to_string()),
            ("de", "passe") | ("palavra", "passe") => Some("password".to_string()),
            _ => None,
        };
        if let Some(joined) = joined {
            words.truncate(words.len() - 2);
            words.push(joined);
        }
    }
    let word = words.pop()?;
    let word = word.as_str();
    // `<input type="password" …>`, `grant_type=password`
    let spaceless = before.trim_end_matches(['"', '\'', '=', ':', ' ']);
    if !own && before[spaceless.len()..].contains(['=', ':']) && ends_word(spaceless, &["type", "Type"]) {
        return None;
    }
    // The end of base64: `…QYmFPw`.
    if word.len() < 4 && words.last().is_some_and(|w| w.len() < 2 && !name.contains(['_', '-', '.'])) {
        return None;
    }
    if words.iter().any(|w| NOT_BEFORE.contains(&w.as_str())) {
        return None;
    }
    match word {
        "mdp" if name.len() > 3 => None,
        _ if name == "PINs" || OTHER_PINS.iter().any(|end| word.ends_with(end)) => Some(Kind::Pin),
        _ if OTHER_SCRIPTS.iter().any(|end| word.ends_with(end)) => Some(Kind::Password),
        "pin" | "geheimzahl" | "pincode" => (words.iter().all(|w| PIN_BEFORE.contains(&w.as_str()))).then_some(Kind::Pin),
        "passphrase" | "passphrases" => Some(Kind::Passphrase),
        "passe" => (before.to_lowercase().ends_with("mot de ") || before.to_lowercase().ends_with("motde")).then_some(Kind::Password),
        "motdepasse" => Some(Kind::Password),
        // `renderPass`, "boarding pass"
        "pass" => {
            let word = words.last().cloned().unwrap_or_else(|| before.trim_end_matches([' ', '"', '\'']).rsplit(|c: char| !c.is_alphanumeric()).next().unwrap_or("").to_lowercase());
            (!PASSES.contains(&word.as_str())).then_some(Kind::Pass)
        }
        // A variable of the shell that names a folder.
        "pwd" if name == "PWD" && before.ends_with(['$', '{']) => None,
        _ if ENDS.iter().any(|end| word.ends_with(end)) || WORDS.contains(&word) => Some(Kind::Password),
        // `SMTPPASS`, `sshpass`; `BYPASS` and `COMPASS` are words of their own.
        _ => (word.ends_with("pass") && ["db", "smtp", "mysql", "pg", "ssh", "ftp", "imap", "ldap", "mail", "admin", "root", "user", "redis", "mongo", "postgres", "wifi", "http", "key"].contains(&&word[..word.len() - 4]))
            .then_some(Kind::Password),
    }
}

/// Whether `c` is a letter of a script that has no spaces between its words: Chinese, Japanese, Thai.
pub(super) fn is_spaceless(c: char) -> bool {
    !c.is_ascii() && c.is_alphanumeric() && !crate::scan::is_word_char(c)
}

/// Whether a label is written in letters that passwords are not: Hebrew, Arabic, Hindi, Chinese, Japanese, Korean.
pub(super) fn is_other_script(name: &str) -> bool {
    name.chars().any(|c| c >= '\u{590}')
}

/// How long the word for "code" or "number" is that stands right behind "PIN" in Chinese, Japanese and Korean.
pub(super) fn code(rest: &str) -> usize {
    ["码", "碼", "コード", "番号", "번호", " 번호", "코드"].iter().find(|word| rest.starts_with(**word)).map_or(0, |word| word.len())
}

/// Whether a field of a table's head says whose or what for the passwords in it are.
pub(super) fn is_account(field: &str) -> bool {
    parts(&field.replace(' ', "_")).iter().any(|word| {
        matches!(
            word.as_str(),
            "user" | "username" | "users" | "login" | "email" | "e-mail" | "mail" | "account" | "name" | "url" | "uri" | "site" | "website" | "host" | "hostname" | "server" | "service" | "system" | "app" | "application" | "device" | "id" | "uid"
                | "ssid" | "network" | "wifi" | "db" | "database" | "domain" | "customer" | "employee" | "person" | "member" | "client" | "title" | "environment" | "role"
                | "benutzer" | "benutzername" | "konto" | "dienst" | "nutzer" | "usuario" | "correo" | "cuenta" | "utilisateur" | "identifiant" | "compte" | "utente" | "conto" | "usuário" | "conta" | "gebruiker" | "gebruikersnaam"
                | "логин" | "пользователь" | "имя" | "用户" | "用户名" | "用戶名" | "账号" | "帳號" | "邮箱" | "ユーザー" | "ユーザー名" | "アカウント" | "사용자" | "아이디" | "계정" | "이메일"
        )
    })
}

/// Whether it says who signs in: beside it, "pass" is no step of a test.
pub(super) fn is_user(field: &str) -> bool {
    matches!(small(field).as_ref(), "user" | "username" | "user name" | "login" | "email" | "usr")
}

/// Whether a line that starts with it is code and no table's head.
pub(super) fn is_keyword(word: &str) -> bool {
    matches!(
        small(word).as_ref(),
        "select" | "insert" | "update" | "delete" | "create" | "from" | "where" | "with" | "import" | "export" | "return" | "def" | "function" | "fn" | "func" | "const" | "let" | "var" | "class" | "struct" | "local" | "global" | "for" | "if" | "print" | "and" | "or"
    )
}

/// Whether a field of a table's head is of an address, where "PIN" is India's postal code.
pub(super) fn is_place(field: &str) -> bool {
    parts(&field.replace(' ', "_")).iter().any(|word| matches!(word.as_str(), "city" | "state" | "district" | "address" | "area" | "town" | "village" | "street" | "country" | "region" | "locality" | "office" | "taluk" | "postal"))
}

/// Whether what stands before the word in a field makes it something else: "Forgot password", "Min password".
pub(super) fn is_question(word: &str) -> bool {
    NOT_BEFORE.contains(&small(word).as_ref())
}

/// The programs that a line of a shell starts behind a variable: `DB_PASSWORD=sunshine npm test`.
pub(super) fn is_command(word: &str) -> bool {
    matches!(
        word,
        "psql" | "pg_dump" | "pg_dumpall" | "pg_restore" | "createdb" | "dropdb" | "mysql" | "mysqldump" | "mysqladmin" | "mariadb" | "mongosh" | "mongo" | "mongodump" | "redis-cli" | "sqlcmd" | "docker" | "docker-compose" | "podman" | "compose"
            | "npm" | "npx" | "pnpm" | "yarn" | "bun" | "bunx" | "node" | "deno" | "python" | "python3" | "pip" | "uv" | "poetry" | "ruby" | "rake" | "rails" | "bundle" | "php" | "composer" | "java" | "mvn" | "gradle" | "go" | "cargo" | "make" | "just"
            | "bash" | "sh" | "zsh" | "fish" | "sudo" | "env" | "exec" | "curl" | "wget" | "ssh" | "scp" | "sftp" | "rsync" | "sshpass" | "git" | "gh" | "terraform" | "tofu" | "ansible" | "ansible-playbook" | "kubectl" | "helm" | "aws" | "gcloud"
            | "az" | "flask" | "django-admin" | "gunicorn" | "uvicorn" | "celery" | "pytest" | "tox" | "jest" | "vitest" | "cypress" | "playwright" | "dbt" | "alembic" | "prisma" | "turbo" | "nx" | "dotnet" | "restic" | "borg" | "vault" | "openssl"
            | "perl" | "nohup" | "time" | "watch" | "echo" | "cat" | "tee" | "export" | "set" | "quis" | "expect" | "smbclient" | "ldapsearch" | "keytool" | "caddy" | "nginx" | "supabase" | "vercel" | "firebase" | "sqlx" | "diesel" | "goose" | "migrate"
    )
}

/// Whether `text` ends in one of `words`, as a word or as the last of a name.
fn ends_word(text: &str, words: &[&str]) -> bool {
    words.iter().any(|word| text.ends_with(word))
}

/// Whether the label is what code chooses, and what follows its colon the other choice: `kind ? "password" : "text"`,
/// `e.type?"password":"select"`. A question before it ends with its own mark: "What's the login? password: …".
pub(super) fn one_of_two(before: &str, touching: bool) -> bool {
    let unquoted = before.trim_end_matches(['"', '\'', '`']);
    let quoted = unquoted.len() < before.len();
    let Some(asked) = unquoted.trim_end_matches([' ', '\t']).strip_suffix('?') else { return false };
    let spaced = unquoted.ends_with([' ', '\t']);
    let condition = asked.lines().next_back().filter(|_| !asked.ends_with('\n')).unwrap_or("");
    // Prettier writes `cond ? password : other`, an answer reads "… ? password: …".
    if spaced { (quoted || !touching) && condition.contains(['=', '(', ')', '&', '|', '{', '[', '<', '>', ';']) && condition.ends_with([' ', '\t']) } else { quoted && !condition.is_empty() }
}

/// Whether the label is the second of two: `user/pass`, `username:password`.
pub(super) fn pair(before: &str) -> bool {
    let Some(first) = before.strip_suffix(['/', ':']) else { return false };
    let from = first.char_indices().rev().take(12).take_while(|(_, c)| c.is_alphanumeric() || *c == '-').last().map_or(first.len(), |(i, _)| i);
    matches!(
        first[from..].to_lowercase().as_str(),
        "user" | "username" | "login" | "email" | "e-mail" | "id" | "name" | "account" | "benutzer" | "benutzername" | "usuario" | "utilisateur" | "utente" | "usr" | "u"
    )
}

/// Whether a user's name stands right before the label: "login jane password …", "user jane, pass …".
pub(super) fn after_user(before: &str) -> bool {
    let mut words = before.lines().next_back().unwrap_or("").split_whitespace().rev().peekable();
    if words.peek().is_some_and(|w| matches!(*w, "and" | "with" | "und" | "/" | "-")) {
        words.next();
    }
    words.next().is_some_and(|name| name.len() > 1 && name.chars().all(|c| c.is_alphanumeric() || "@._-,".contains(c)))
        // The first word of a string stands behind its quote.
        && words.next().and_then(|w| w.rsplit(['"', '\'', '`']).next()).is_some_and(|w| matches!(w.trim_end_matches(':').to_lowercase().as_str(), "user" | "username" | "login" | "benutzer" | "usuario" | "utilisateur"))
}

/// How long a word is that belongs to the label with a separator behind it: "PIN code:", "password 2:".
pub(super) fn noun(rest: &str) -> usize {
    let len = rest.find(|c: char| !c.is_alphanumeric()).unwrap_or(0);
    let then = rest[len..].trim_start_matches(' ');
    // "password 2: …", but not "password 2:x9…".
    let count = (1..=2).contains(&len) && rest[..len].bytes().all(|b| b.is_ascii_digit()) && !then.get(1..).is_some_and(|value| value.starts_with(|c: char| !c.is_whitespace()));
    let known = count
        || matches!(
            small(&rest[..len]).as_ref(),
            "code" | "number" | "nummer" | "provisoire" | "temporaire" | "actuel" | "temporal" | "provisional" | "actual" | "nueva" | "temporanea" | "provvisoria" | "attuale" | "temporária" | "provisória" | "atual"
        );
    if known && (then.starts_with([':', '=']) || says(then.split(' ').next().unwrap_or(""))) { len } else { 0 }
}

/// Whether what follows a comma or a line break is the next name: `,User=…`, `,host:…`.
pub(super) fn starts_key(rest: &str) -> bool {
    let len = name_length(rest, false);
    rest[len..].starts_with(['=', ':']) && is_name(&rest[..len])
}

/// Whether what follows an ampersand or a semicolon is the next setting: `&useSSL=false`, `;User Id=jane`.
pub(super) fn starts_pair(rest: &str, spaces: bool) -> bool {
    let len = name_length(rest, spaces);
    rest[len..].starts_with('=') && is_name(rest[..len].trim_end())
}

/// Whether what follows a comma is a name in quotes: `,"host":…`.
pub(super) fn starts_quoted_key(rest: &str) -> bool {
    let Some(quote) = rest.chars().next().filter(|c| matches!(c, '"' | '\'')) else { return false };
    let len = name_length(&rest[1..], true);
    len > 0 && rest[1 + len..].starts_with(quote)
}

fn name_length(rest: &str, spaces: bool) -> usize {
    rest.bytes().take(32).take_while(|&b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.') || spaces && b == b' ').count()
}

/// Whether `name` is written as a name of a setting is: `host`, `User Id`, `sslMode`. One of random letters has `,XqB=` too.
fn is_name(name: &str) -> bool {
    let name = name.trim_end_matches(|c: char| c.is_ascii_digit()).as_bytes();
    let (lower, upper) = (u8::is_ascii_lowercase, u8::is_ascii_uppercase);
    let words = name.windows(2).all(|w| usual(w[0] as char, w[1] as char) || lower(&w[0]) && upper(&w[1]));
    // A capital starts a word of its own, or all are capitals.
    let regular = !name.iter().any(lower) || !name.windows(3).any(|w| lower(&w[1]) && upper(&w[2]) && !lower(&w[0]) || upper(&w[0]) && upper(&w[1]));
    matches!(name, b"id" | b"db" | b"to" | b"ip" | b"Id" | b"ID" | b"PWD" | b"pwd" | b"ssl" | b"tls" | b"url")
        || name.len() > 2 && name[0].is_ascii_alphabetic() && !name.iter().any(u8::is_ascii_digit) && words && regular && name.iter().any(|c| b"aeiouyAEIOUY".contains(c))
}

/// Whether what follows a `<` is the rest of a tag: `/password>`, `br>`, and `span` where a space follows.
pub(crate) fn tag(rest: &str) -> bool {
    let name = rest.strip_prefix('/').unwrap_or(rest);
    let len = name.bytes().take(32).take_while(|&b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b':' | b'.')).count();
    if name.len() < rest.len() {
        return name.starts_with(|c: char| c.is_ascii_alphabetic()) && name[len..].starts_with('>');
    }
    matches!(&name[..len], "br" | "code" | "dd" | "div" | "em" | "hr" | "kbd" | "li" | "span" | "strong" | "td" | "tr" | "ul") && (name.len() == len || name[len..].starts_with(['>', '/']))
}

/// Whether a word goes on with the next variable of a query: `…&useSSL=false`.
pub(super) fn query(word: &str) -> bool {
    word.match_indices('&').any(|(i, _)| starts_pair(&word[i + 1..], false))
}

/// `word` in small letters; most are already.
fn small(word: &str) -> Cow<'_, str> {
    if word.chars().any(char::is_uppercase) { Cow::Owned(word.to_lowercase()) } else { Cow::Borrowed(word) }
}

/// What a sentence says the password with: "is", "lautet", "to".
pub(crate) fn says(word: &str) -> bool {
    matches!(
        small(word.trim_end_matches([':', '='])).as_ref(),
        "is" | "was" | "are" | "were" | "to" | "being" | "ist" | "sind" | "war" | "lautet" | "auf" | "est" | "était" | "es" | "son" | "era" | "é" | "è" | "e" | "sono" | "são" | "foi" | "zijn" | "er" | "är"
            | "on" | "to:" | "jest" | "je" | "este" | "είναι" | "это" | "="
    ) || matches!(word, ":" | "=")
}

/// What may stand between "is" and the password.
pub(crate) fn adverb(word: &str) -> bool {
    matches!(
        small(word).as_ref(),
        "now" | "still" | "currently" | "just" | "simply" | "always" | "again" | "set" | "changed" | "been" | "reset" | "temporarily" | "jetzt" | "noch" | "immer" | "nun" | "maintenant" | "toujours" | "ahora"
            | "agora" | "ora" | "adesso" | "nu" | "aktuell" | "called"
    )
}

/// What says what a password is for: "for the wifi", "du wifi", "от wifi".
pub(crate) fn preposition(word: &str) -> bool {
    matches!(
        small(word).as_ref(),
        "for" | "of" | "on" | "at" | "in" | "from" | "to" | "here" | "für" | "vom" | "von" | "zum" | "zur" | "im" | "am" | "du" | "de" | "des" | "pour" | "del" | "para" | "da" | "do" | "dla" | "voor" | "van" | "per"
            | "di" | "della" | "til" | "för" | "till" | "k" | "для" | "от" | "к" | "d'ordine" | "has" | "had"
    )
}

/// Whether the word means "word" too, or "key": only a value that can't be one counts after it.
pub(super) fn any_word(name: &str) -> bool {
    matches!(name.to_lowercase().as_str(), "parola" | "parole" | "clave")
}

/// The operators whose other side is a default: `process.env.PW || "…"`.
pub(super) fn operator(code: &str) -> bool {
    code.ends_with("||") || code.ends_with("??") || code.ends_with(" or") || code.ends_with("?:")
}

/// The last name of `code`: `from` of `String::from`.
fn last_name(code: &str) -> &str {
    &code[code.char_indices().rev().take_while(|(_, c)| c.is_alphanumeric() || *c == '_').last().map_or(code.len(), |(i, _)| i)..]
}

/// Calls that make a string of the one they are given: `String::from("…")`, `Some("…")`.
pub(super) fn makes_string(call: &str) -> bool {
    let path = call.trim_start_matches("new ").chars().all(|c| c.is_alphanumeric() || matches!(c, '_' | ':' | '.' | '<' | '>' | '(') );
    path && matches!(last_name(call), "from" | "Some" | "String" | "SecretString" | "SecureString" | "SecretStr" | "Secret" | "str" | "string" | "new" | "of" | "to_string" | "Buffer")
}

/// Calls that read a variable, whose second argument is a default: `os.getenv("PW", "…")`.
pub(super) fn reads_variable(call: &str) -> bool {
    matches!(last_name(call), "get" | "getenv" | "env" | "getEnv" | "get_env" | "Getenv" | "var" | "fetch" | "getProperty" | "config" | "environ")
}

/// A PIN: four to eight digits by themselves, not a number of something.
pub(super) fn is_pin(value: &str, after: &str) -> bool {
    (4..=8).contains(&value.len()) && value.bytes().all(|b| b.is_ascii_digit()) && !counts(after)
}

/// Whether six digits after "PIN" are a postal code of India: "Bengaluru, PIN 560001", and in Hindi without a word more.
pub(super) fn is_postal_code(value: &str, name: &str, before: &str) -> bool {
    let before = before.to_lowercase();
    value.len() == 6 && !value.starts_with(['0', '9']) && (name.ends_with("पिन") || ["nagar", "india", "delhi", "mumbai", "bengaluru", "bangalore", "chennai", "kolkata", "hyderabad", " pune", " marg"].iter().any(|place| before.contains(place)))
}

/// Whether the word before "pin" leaves it a number of a person's: not "GPIO pin", "version pin".
pub(super) fn own_pin(before: &str) -> bool {
    let word = before.trim_end_matches([' ', '_', '"', '\'', '`']).rsplit(|c: char| !c.is_alphanumeric()).next().unwrap_or("").to_lowercase();
    !matches!(word.as_str(), "gpio" | "version" | "led" | "data" | "map" | "digital" | "analog" | "input" | "output" | "ground" | "clock" | "reset" | "ssl" | "cert" | "certificate" | "release" | "commit")
}

/// Whether what follows a number says what it counts: "12 characters", "8-64", "90 days".
fn counts(after: &str) -> bool {
    let rest = after.trim_start_matches([' ', '-']);
    let word: String = rest.chars().take_while(|c| c.is_alphabetic()).collect::<String>().to_lowercase();
    // The number goes on: a date, a decimal, a range.
    after.strip_prefix(['.', ':', '/', ',', '-']).is_some_and(|r| r.starts_with(|c: char| c.is_ascii_digit()))
        || after.starts_with('%')
        // One group of more: "1234 5678".
        || after.starts_with(' ') && rest.starts_with(|c: char| c.is_ascii_digit())
        || matches!(
            word.as_str(),
            "characters" | "character" | "chars" | "char" | "bytes" | "bits" | "bit" | "byte" | "digits" | "digit" | "days" | "day" | "hours" | "minutes" | "seconds" | "times" | "words" | "letters" | "symbols" | "ms"
                | "zeichen" | "stellen" | "ziffern" | "caractères" | "caracteres" | "caratteri" | "tekens" | "znaków" | "of" | "x" | "found" | "users" | "attempts" | "failed" | "passed" | "pins"
        )
}

/// Words that stand where a password would and are none, in small letters: types, states, words of forms, the accounts
/// and passwords everyone has, and what documents write in a password's place.
const PLAIN: &[&str] = &[
    "string", "str", "text", "varchar", "char", "bytes", "byte", "number", "integer", "boolean", "bool", "object", "array", "void", "unsafe", "self", "null", "none", "undefined", "true", "false", "yes",
    "unknown", "any", "never", "type", "types", "optional", "required", "require", "hidden", "enabled", "enable", "disabled", "disable", "basic", "digest", "bearer", "auto", "automatic", "manual", "default", "defaults",
    "invalid", "valid", "wrong", "incorrect", "correct", "missing", "empty", "blank", "unset", "expired", "compromised", "forgot", "forgotten", "changed", "updated", "weak", "strong", "secure", "insecure",
    "secret", "secrets", "password", "passwords", "passwd", "pass", "passphrase", "passcode", "token", "credential", "credentials", "user", "username", "login", "email", "name", "admin", "administrator", "root",
    "guest", "test", "testing", "tests", "tester", "demo", "example", "examples", "sample", "dummy", "fake", "mock", "stub", "foo", "foobar", "foobaz", "changeme", "change", "changeit", "placeholder", "redacted", "censored", "masked", "removed",
    "postgres", "postgresql", "mysql", "mariadb", "mongo", "mongodb", "redis", "rabbitmq", "minio", "minioadmin", "oracle", "sqlserver", "elastic", "elasticsearch", "grafana", "vagrant", "docker", "ubuntu", "debian", "alpine", "raspberry", "toor", "sa",
    "localhost", "local", "dev", "prod", "staging", "here", "below", "above", "value", "variable", "field", "input", "label", "title", "header", "body", "form", "query", "param", "params", "description", "message", "error",
    "todo", "tbd", "see", "ask", "same", "not", "is", "are", "was", "the", "this", "that", "your", "yours", "mine", "our", "when", "where", "which", "what", "with", "without", "and", "but", "for", "from", "must", "should", "will", "can", "may", "has", "have", "been", "being",
    "stored", "saved", "sent", "shown", "encrypted", "hashed", "hash", "plain", "plaintext", "protected", "generated", "random", "set", "reset", "update", "create", "created", "show", "hide", "confirm", "repeat", "again", "current", "new", "old", "next", "only", "also",
    "pending", "other", "nil", "lock", "locked", "unlock", "padlock", "key", "keys", "keyword", "shield", "eye", "visible", "sensitive", "short", "long", "bcrypted", "authentication", "opaque", "deprecated", "different", "mismatch", "constructor", "ignored", "ignore", "omitted", "inherit", "prompt", "interactive", "environment", "found", "fail", "failed", "found",
];

/// Words that make a value one of those with others: `your-password`, `mysql_native_password`.
static HINTS: Lazy<AhoCorasick> = Lazy::new(|| holds(HINT_WORDS));
const HINT_WORDS: &[&str] = &[
    "password", "passwd", "passwort", "passphrase", "passcode", "secret", "pwd", "your", "changeme", "example", "placeholder", "redacted", "token", "username", "auth", "field", "input", "error", "invalid", "required", "label", "button",
    "form", "native", "login", "credential", "here", "replace", "insert", "enter", "dummy", "sample", "contraseña", "wachtwoord", "kennwort", "senha", "string", "varchar",
];

/// Names of methods, standards and programs that a text about passwords is full of: `SHA-256`, `Argon2id`, `1Password`.
const TECHNICAL: &[&str] = &[
    "sha", "md", "bcrypt", "argon", "pbkdf", "scrypt", "hmac", "aes", "rsa", "ecdsa", "ed", "curve", "base", "utf", "iso", "rfc", "tls", "tlsv", "ssl", "sslv", "oauth", "openid", "oidc", "saml", "pkcs", "x", "totp", "hotp", "fido", "webauthn", "http",
    "https", "ipv", "win", "int", "uint", "scram", "keepass", "keepassxc", "ntlm", "ntlmv", "ripemd", "blake", "chacha",
];

/// Letters and digits that are a variable's name or a type more often than a password: `arg1`, `value2`, `u32`.
const NAMES: &[&str] = &[
    "arg", "args", "param", "val", "value", "var", "str", "string", "text", "tmp", "temp", "input", "token", "key", "user", "username", "pass", "password", "pwd", "pw", "passwd", "passphrase", "secret", "new", "old", "u", "i", "f", "s", "p", "x", "y",
    "n", "a", "b", "c", "v", "e", "t", "id", "name", "col", "column", "row", "line", "item", "data", "res", "result", "test", "foo", "bar", "char", "int", "float", "uint", "db", "env", "field", "version", "step", "l",
];

/// What a value is made of.
struct Shape {
    lower: usize,
    upper: usize,
    digits: usize,
    /// Of scripts that have no small and capital letters.
    letters: usize,
    signs: usize,
    /// Signs that a word or a name has none of.
    odd: usize,
    /// A capital after a small letter.
    inner: bool,
    /// How often a letter stands beside a digit.
    turns: usize,
}

fn shape(value: &str) -> Shape {
    let mut s = Shape { lower: 0, upper: 0, digits: 0, letters: 0, signs: 0, odd: 0, inner: false, turns: 0 };
    let mut before = ' ';
    for c in value.chars() {
        if c.is_ascii_digit() {
            s.digits += 1;
            s.turns += usize::from(before.is_alphabetic());
        } else if c.is_alphabetic() {
            if c.is_uppercase() {
                s.upper += 1;
                s.inner |= before.is_lowercase();
            } else if c.is_lowercase() {
                s.lower += 1;
            } else {
                s.letters += 1;
            }
            s.turns += usize::from(before.is_ascii_digit());
        } else {
            s.signs += 1;
            s.odd += usize::from("!@#$%^&*+=?~".contains(c));
        }
        before = c;
    }
    s
}

/// Which letters stand behind each of `a` to `z` in words and in the names of code: the 350 most usual pairs of 676, counted
/// in the names of Rust's packages and a list of English words.
const PAIRS: [&str; 26] = [
    "bcdefghiklmnprstuvwxyz", "abeijlorsuy", "acehiklorstuy", "adegilmnorsuy", "abcdefghiklmnopqrstuvwxy", "aefilortuy",
    "aeghilmnorstuy", "aeilmnortuy", "abcdefgiklmnoprstuvxz", "aeou", "aeilnosy", "abcdefgiklmnopstuvy", "abeimnopsuy",
    "abcdefghiklmnoprstuvwy", "abcdefghiklmnoprstuvwxyz", "aehiloprstuy", "u", "abcdefghiklmnoprstuvwy",
    "acehiklmnopqstuwy", "acefhiklmnoprstuwy", "abcdefgilmnoprst", "aeio", "aehinor", "aceiopty", "acdegilmnoprst",
    "aeio",
];

/// How long a password is that a generator makes, at most. A longer value without a space is a token or a line of code.
const GENERATED: usize = 64;

/// Whether `value` is letters, digits and signs in no order, as a generator of passwords makes them: `kX4wPqRtZb`,
/// `kXwPqRtZbM`, `x7!Kq;b2(Wq`. Names in code have words, whose letters follow each other as in others and change to a
/// capital or a digit now and then (`newPassword`, `IntoIter2`).
pub(super) fn generated(value: &str, place: Place) -> bool {
    if !(8..=GENERATED).contains(&value.len()) {
        return false;
    }
    let chars: Vec<char> = value.chars().collect();
    let s = shape(value);
    let letters = s.lower + s.upper + s.letters;
    if chars.len() < 8 || letters < 3 {
        return false;
    }
    let kinds = [s.lower, s.upper, s.digits].iter().filter(|&&n| n > 0).count();
    // Pairs that no word has, changes of kind, and how many letters stand in words of three or more.
    let (mut odd, mut turns, mut words) = (0, 0, 0);
    // How long the word at hand is, and whether it holds such a pair.
    let (mut len, mut none) = (0, false);
    for (i, &c) in chars.iter().enumerate() {
        let before = i.checked_sub(1).map_or(' ', |i| chars[i]);
        let (joined, letter) = (before.is_alphabetic(), c.is_alphabetic());
        let capital = c.is_uppercase() && (before.is_lowercase() || chars.get(i + 1).is_some_and(|c| c.is_lowercase()));
        turns += usize::from(joined && c.is_ascii_digit() || letter && before.is_ascii_digit() || joined && capital);
        if !joined || !letter || capital {
            words += if len >= 3 && !none { len } else { 0 };
            (len, none) = (0, false);
        } else if !usual(before, c) {
            odd += 1;
            none = true;
        }
        len += usize::from(letter);
    }
    words += if len >= 3 && !none { len } else { 0 };
    let score = 2 * odd + 3 * (turns + s.signs);
    if s.signs == 0 {
        // Small letters alone: `vphbxmxm`, but not `aaaaaaaa`.
        let several = || chars.iter().any(|&c| c != chars[0]) && chars.windows(3).any(|w| w[0] != w[2]);
        return if kinds > 1 { 5 * score + 4 >= 4 * chars.len() && 5 * words <= 3 * chars.len() && (turns > 1 || odd > 2) } else { 3 * odd >= chars.len() && several() };
    }
    let snake = (s.upper == 0 || s.lower == 0) && chars.iter().all(|&c| c.is_alphanumeric() || c == '_');
    (kinds > 1 || s.signs > 2 && words == 0) && score + 1 >= chars.len() && 2 * words < chars.len() && !snake && !written(value, place)
}

/// Whether two letters follow each other in words.
fn usual(first: char, second: char) -> bool {
    let (first, second) = (first.to_ascii_lowercase(), second.to_ascii_lowercase());
    !first.is_ascii_lowercase() || !second.is_ascii_lowercase() || PAIRS[(first as u8 - b'a') as usize].contains(second)
}

/// What code and markup have, and a password with a sign beside a letter hardly ever: a class of a regular expression, a
/// manual page's fonts and quotes, a page's entities, the names of [`HINT_WORDS`].
static WRITTEN: Lazy<AhoCorasick> = Lazy::new(|| holds(&["(?", "a-z", "A-Z", "0-9", "\\fB", "\\fI", "\\fR", "\\fP", "\\f[", "\\f(", "\\*(", "&lt;", "&gt;", "<!--", "=%s", "(0,"]));
static OPERATORS: Lazy<AhoCorasick> = Lazy::new(|| holds(&["=>", "->", "()", "::", "==", ")(", "})", "[]", "}=", "}}", "</", ":{", ":[", ",{", "){", ").", "+="]));

/// Whether a value full of signs is code: an operator, a variable of a template, a class of a regular expression, a call.
fn written(value: &str, place: Place) -> bool {
    let word = |c: u8| c.is_ascii_alphanumeric() || c == b'_';
    let variable = value.starts_with('%') && value.ends_with('%')
        || value.strip_prefix('$').is_some_and(|name| name.bytes().all(word) && (name.contains('_') || !name.bytes().any(|b| b.is_ascii_lowercase())));
    let template = [("${", '}'), ("{{", '}'), ("#{", '}'), ("%{", '}'), ("$(", ')'), ("%(", ')')].iter().any(|(open, close)| value.find(open).is_some_and(|i| value[i..].contains(*close)));
    let formats = value.matches("%d").count() + value.matches("%s").count() > 1;
    // Code has two operators, or no digit beside both small and capital letters, or is long; a sentence and an `.env` line
    // have none.
    let has = |kind: fn(&u8) -> bool| value.as_bytes().iter().any(kind);
    let all_kinds = has(u8::is_ascii_lowercase) && has(u8::is_ascii_uppercase) && has(u8::is_ascii_digit);
    let password = value.len() < 40 && (value.contains(['#', '%', '^', '~', '@', '`']) || matches!(place, Place::Env | Place::Said | Place::Credential)) || value.len() < 24 && all_kinds && OPERATORS.find_iter(value).count() < 2;
    let operator = value.ends_with("++") || value.starts_with("--") || !password && OPERATORS.is_match(value);
    // `ENC[…`, `Option<…`, `src1_data[…`, `n.call(…`: a word right before a bracket, or at the start of its name.
    let plain = |letters: &str| letters.len() > 2 && letters.as_bytes().windows(2).all(|w| usual(w[0] as char, w[1] as char) && w[0].is_ascii_lowercase() == w[1].is_ascii_lowercase());
    let named = value.match_indices(['[', '(', '<']).any(|(i, _)| {
        let name = &value[value[..i].bytes().rposition(|b| !word(b)).map_or(0, |i| i + 1)..i];
        let sign = |c: char| !c.is_ascii_alphabetic();
        name.split(sign).next().is_some_and(plain) || name.rsplit(sign).next().is_some_and(|last| plain(last) || last.get(1..).is_some_and(plain))
    });
    variable || template || formats || named || operator || WRITTEN.is_match(value) || HINTS.is_match(&value.to_ascii_lowercase())
}

/// Whether `value` is one of quis's own placeholders, or of the gate's: `SECRET_1`, `CODENAME_2`.
fn is_placeholder(value: &str) -> bool {
    value.rsplit_once('_').is_some_and(|(category, number)| {
        !number.is_empty()
            && !number.starts_with('0')
            && number.bytes().all(|b| b.is_ascii_digit())
            && category.starts_with(|c: char| c.is_ascii_uppercase())
            && category.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
    })
}

/// Whether one of quis's own placeholders stands in `value` as a word.
pub(super) fn holds_placeholder(value: &str) -> bool {
    value.contains('_') && crate::BUILT_IN_CATEGORIES.iter().chain(&[crate::TERM]).any(|category| {
        value.match_indices(category).any(|(i, _)| {
            let number = value[i + category.len()..].strip_prefix('_').unwrap_or("");
            let digits = number.bytes().take_while(u8::is_ascii_digit).count();
            let word = |c: Option<char>| c.is_some_and(|c| c.is_alphanumeric() || c == '_');
            digits > 0 && !word(value[..i].chars().next_back()) && !word(number[digits..].chars().next())
        })
    })
}

fn holds(words: &[&str]) -> AhoCorasick {
    AhoCorasick::new(words).expect("valid words")
}

/// What a template or a format is filled in at, and what hides or shortens a text.
static FILLED_IN: Lazy<AhoCorasick> = Lazy::new(|| holds(&["${", "{{", "#{", "$(", "<%", "[u8", "%d", "%s", "%(", "***", "...", "…", "••"]));
/// Passwords that documents and settings are delivered with.
static EVERYONES: Lazy<AhoCorasick> = Lazy::new(|| holds(&["changeme", "change_me", "change-me", "redacted", "example", "placeholder", "yourpass", "your_", "your-", "abcdefg"]));

/// What stands for a password: a placeholder, a template, a word everyone writes there.
fn stands_for_one(value: &str) -> bool {
    let first = value.chars().next().unwrap_or(' ');
    let lower = value.to_lowercase();
    value.chars().all(|c| c == first)
        || !value.chars().any(char::is_alphanumeric)
        || lower.trim_matches(|c: char| !c.is_alphanumeric()).chars().all(|c| c == 'x')
        || is_placeholder(value)
        || holds_placeholder(value)
        || value.starts_with(['<', '[', '{'])
        || value.contains('|') && value.split('|').all(|rule| rule.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b':' | b',' | b'_')))
        || value.contains('%') && value.split(['%', '-', '_', ':', '/']).all(|p| matches!(p, "" | "s" | "d" | "S" | "D"))
        || value.starts_with('%') && (value.ends_with('%') || value[1..].starts_with(['(', '{']) || value.len() == 2)
        || value.starts_with('$') && !(value[1..].starts_with(|c: char| c.is_ascii_digit()) && value.len() > 3)
        || FILLED_IN.is_match(value)
        || (value.contains('{') && value.contains('}') && !value.contains(' '))
        || EVERYONES.is_match(&lower)
        || [PLAIN, ENDS, WORDS].iter().any(|words| words.contains(&lower.trim_matches(|c: char| !c.is_alphanumeric())))
}

/// A hash, which follows the rules hashes have ([`crate::sensitive`]).
fn is_hash(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    ["$2a$", "$2b$", "$2y$", "$1$", "$5$", "$6$", "$y$", "$apr1$", "$argon2", "$pbkdf2", "$scrypt", "{ssha", "{sha", "{crypt", "pbkdf2:", "pbkdf2_", "scrypt:", "scram-sha", "sha256:", "sha512:", "md5:", "bcrypt:"].iter().any(|s| lower.starts_with(s))
        || (value.len() >= 32 && value.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// A path, an address, or a reference into a store of secrets.
fn is_path(value: &str) -> bool {
    let named = value.contains("://") || ["arn:", "vault:", "file:", "env:", "op:", "ref:", "ssm:", "secret:"].iter().any(|s| value.starts_with(s));
    let bytes = value.as_bytes();
    named
        || value.starts_with(['/', '~']) && value[1..].chars().all(|c| c.is_alphanumeric() || matches!(c, '/' | '.' | '_' | '-'))
        || value.starts_with("./")
        || value.starts_with("../")
        || (bytes.len() > 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && matches!(bytes[2], b'\\' | b'/'))
        || value.rsplit_once('.').is_some_and(|(name, ending)| {
            !name.is_empty()
                && matches!(
                    ending,
                    "md" | "txt" | "json" | "yaml" | "yml" | "toml" | "ini" | "conf" | "env" | "js" | "ts" | "tsx" | "jsx" | "py" | "rb" | "rs" | "go" | "java" | "php" | "html" | "css" | "sh" | "pem" | "key" | "png" | "svg" | "pdf"
                        | "vue" | "svelte" | "com" | "org" | "net" | "io" | "dev" | "app" | "de"
                )
        })
}

/// `req.body.password1`, `user?.password`, `process.env.PW!`: names with dots between them.
fn is_reference(value: &str) -> bool {
    let value = value.trim_end_matches(['!', '?']);
    // `St#state.pass`
    value.contains('.')
        && value.split(['.', '#']).all(|name| {
            let name = name.trim_end_matches(['!', '?']);
            name.starts_with(|c: char| c.is_alphabetic() || matches!(c, '_' | '$')) && name.chars().all(|c| c.is_alphanumeric() || matches!(c, '_' | '$'))
        })
}

/// A number, however it is written: `4096`, `1326u32`, `0x1F`, `1.2345`, `2026-12-24`, `8-64`, `50%`.
fn is_figure(value: &str) -> bool {
    // `^1.2.3`
    let value = value.trim_start_matches(['^', '~', '>', '=', '<']);
    let digits = value.bytes().take_while(u8::is_ascii_digit).count();
    let rest = &value[digits..];
    value.starts_with("0x")
        || value.chars().all(|c| c.is_ascii_digit() || ".,:/-+%_()".contains(c)) && value.bytes().any(|b| !b.is_ascii_digit())
        || digits > 0 && matches!(rest, "u8" | "u16" | "u32" | "u64" | "i32" | "i64" | "L" | "UL" | "U" | "f" | "usize" | "ms" | "s" | "x" | "px" | "h" | "d" | "kb" | "KB" | "MB" | "GB" | "th" | "st" | "nd" | "rd")
        || digits > 0 && counts(rest)
        // `v2.1`
        || value.strip_prefix('v').is_some_and(|v| v.starts_with(|c: char| c.is_ascii_digit()) && v.contains('.'))
}

/// `SHA-256`, `Argon2id`, `2FA`, `1Password`.
fn is_technical(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    let letters = lower.bytes().take_while(u8::is_ascii_lowercase).count();
    let rest = &lower[letters..];
    (TECHNICAL.contains(&&lower[..letters]) && rest.trim_start_matches(['-', '_', '/']).starts_with(|c: char| c.is_ascii_digit()) && !value.contains(['!', '@', '#', '$', '?', '*']))
        || lower.strip_prefix("2fa").is_some_and(|rest| !rest.starts_with(|c: char| c.is_ascii_lowercase()))
        || ["-sha2", "sha256", "sha512", "ed25519", "ed448"].iter().any(|s| lower.contains(s))
        || ["1password", "2-factor", "3des", "scram-sha", "pbkdf2-", "hmac-sha"].iter().any(|s| lower.starts_with(s))
}

/// Code: calls, types, operators, selectors, tags. A password may hold brackets too, but then it holds everything else as well.
fn is_code(value: &str, s: &Shape) -> bool {
    let joined = value.split_once(['+', '/']).is_some_and(|(a, b)| [a, b].iter().all(|n| n.starts_with(|c: char| c.is_ascii_alphabetic()) && n.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')));
    // `range1+range2`, `Sz1/binary`, `n_pass++`, `*.sqlite*`
    if joined || value.ends_with("/binary") || value.ends_with("++") || value.contains('*') && s.digits == 0 || value.matches(':').count() > 1 {
        return true;
    }
    if ["()", "::", "==", "!=", "->", "=>", "||", "&&", ".(", "(\"", "('", "</", "/>"].iter().any(|op| value.contains(op)) {
        return true;
    }
    let everything = s.lower > 0 && s.upper > 0 && s.digits > 0;
    if value.starts_with(['&', '*', ':', '@', '!', '#', '.', '?', '|', '=', '-', '(', ',']) {
        // `!secret`, `@password`, `:password1`, `#password2`, `-1`; `!!ownPass`, `@overload(foo)`
        let name = &value[1..];
        if !everything || name.starts_with(['!', '[', '(', '&']) || name.contains('(') {
            return true;
        }
    }
    // `CharField(max_length=128)`: a name, then its arguments.
    let called = value.split_once(['(', '[', '<']).is_some_and(|(name, _)| {
        name.len() >= 4 && name.bytes().take(4).all(|b| b.is_ascii_alphabetic() || b == b'_') && name.chars().all(|c| c.is_alphanumeric() || matches!(c, '_' | '.' | '$'))
    });
    // `y?P.value:void`, `t}=e`
    if called || value.split_once('?').is_some_and(|(_, rest)| rest.contains(':') || rest.starts_with('.')) || value.contains("}=") || value.contains("}}") {
        return true;
    }
    value.contains(['(', '[', '{', '<', '>', '|', ')', ']', '}']) && !(everything && s.odd > 0)
}

/// Three words or more with dashes between them, as a generator makes them. Three are also a name (`one-time-code`), so
/// none of them is short, or a word that names something in a program.
fn is_word_chain(value: &str) -> bool {
    let words: Vec<&str> = value.split('-').collect();
    let three = words.len() == 3;
    words.len() >= 3 && words.iter().all(|w| w.len() >= if three { 4 } else { 3 } && w.bytes().all(|b| b.is_ascii_lowercase()) && !HINT_WORDS.contains(w) && !common(w)) && words.iter().filter(|w| PLAIN.contains(w)).count() < if three { 1 } else { 2 }
}

/// Words of sentences, which a passphrase of random words rarely has.
fn common(word: &str) -> bool {
    matches!(
        word,
        "a" | "an" | "the" | "your" | "you" | "my" | "me" | "we" | "it" | "its" | "in" | "on" | "at" | "to" | "of" | "for" | "from" | "by" | "with" | "and" | "or" | "is" | "are" | "be" | "as" | "if" | "that" | "this" | "than" | "least"
            | "enter" | "please" | "must" | "used" | "use" | "using" | "need" | "know" | "something" | "longer" | "made" | "should" | "can" | "will" | "not" | "no" | "der" | "die" | "das" | "ein" | "eine" | "und" | "le" | "la" | "les" | "el" | "una" | "un"
            | "sentence" | "words" | "word" | "key" | "private" | "file" | "when" | "same" | "prompt" | "read" | "get" | "set" | "after" | "before" | "all" | "any" | "only" | "protect" | "decrypt" | "encrypt" | "open" | "up" | "how" | "what"
    )
}

/// The words of a passphrase, spaces between them: small letters only, and none of a sentence.
pub(super) fn passphrase(value: &str) -> bool {
    let (mut words, mut plain) = (0, 0);
    for word in value.split(' ') {
        words += 1;
        if words > 12 || word.len() < 3 || !word.bytes().all(|b| b.is_ascii_lowercase()) || common(word) || HINT_WORDS.contains(&word) {
            return false;
        }
        plain += usize::from(PLAIN.contains(&word));
    }
    words >= 4 && plain < 2
}

/// Whether a text of several words in quotes can only be a password: a passphrase of small letters, or a digit, a sign and
/// no word of a sentence in it. What a form says of a password (`"Min. 8 characters!"`) has one or counts something.
pub(super) fn phrase(value: &str) -> bool {
    let s = shape(value);
    let words = value.split(' ').count();
    let empty = |word: &str| !word.contains(char::is_alphanumeric);
    if !(2..=12).contains(&words) || value.split(' ').any(empty) || value.contains("  ") || value.starts_with([',', ';']) || value.contains(['{', '}', '<', '>', ':', '%', '|', '=', '(', '[', '_', '\t', '\n']) {
        return false;
    }
    passphrase(value)
        || words <= 6 && s.digits > 0 && s.odd > 0 && s.lower + s.upper > 2 && s.letters == 0
            && value.is_ascii()
            && !value.ends_with(['.', '?'])
            && value.split(' ').all(|word| {
                let word = small(word.trim_matches(|c: char| !c.is_alphanumeric()));
                !(common(&word) || HINT_WORDS.contains(&word.as_ref()) || PLAIN.contains(&word.as_ref()))
            })
            && !value.match_indices(' ').any(|(i, _)| value[..i].ends_with(|c: char| c.is_ascii_digit() || c == '+') && counts(&value[i..]))
}

/// Whether a word of a sentence stands in `line`, or a sign that parts two of them.
pub(super) fn is_sentence(line: &str) -> bool {
    line.split(' ').any(|word| common(&small(word)) || word.ends_with([',', '.', ':', ';', '?']))
}

/// Whether `value` holds a digit or a sign beside its letters.
pub(super) fn more_than_a_word(value: &str) -> bool {
    let s = shape(value);
    let letters = s.lower + s.upper + s.letters;
    letters > 0 && value.chars().count() >= 6 && (s.digits > 0 || s.odd > 0)
}

/// Whether `value` can be a password at `place`, `after` being what follows it.
pub(super) fn is_password(value: &str, place: Place, after: &str) -> bool {
    let len = value.chars().count();
    if !(4..=super::LONGEST).contains(&len) || value.contains(char::is_whitespace) {
        return false;
    }
    // The next password's name in it, or at its end (`"&password="`): data or code.
    if ["pw=", "pwd=", "pass=", "word="].iter().any(|name| if place == Place::Quoted { value.ends_with(name) } else { value.contains(name) }) {
        return false;
    }
    // Escaped letters of a translation: `"密码"`.
    let escaped = || value.contains("\\x") || value.split("\\u").skip(1).any(|c| c.starts_with('{') || c.len() >= 4 && c.bytes().take(4).all(|b| b.is_ascii_hexdigit()));
    if generated(value, place) {
        if is_placeholder(value) || holds_placeholder(value) || is_hash(value) || is_path(value) || value.starts_with("0x") || escaped() {
            return false;
        }
        // Right after the word, a sentence goes on more often than not.
        let s = shape(value);
        if place != Place::Beside || s.lower > 0 && s.upper > 0 && s.digits > 0 && value.starts_with(char::is_alphanumeric) && !value.contains([',', ';', '_']) {
            return true;
        }
    }
    // Without quotes, a quote is the text's around it, and a word in small letters is a word.
    let sentence = !matches!(place, Place::Quoted | Place::Env | Place::Credential);
    let code = matches!(place, Place::Colon | Place::Equals | Place::Query | Place::Option);
    let quote = value.contains('\'') && place != Place::Env || value.contains(['"', '`']) && (code || value.starts_with(['"', '`']));
    if place != Place::Quoted && quote || sentence && value.bytes().all(|b| b.is_ascii_lowercase()) || value.contains('\\') && (!value.contains(|c: char| c.is_ascii_digit()) || WRITTEN.is_match(value)) {
        return false;
    }
    let s = shape(value);
    let letters = s.lower + s.upper + s.letters;
    if place != Place::Quoted && (letters > 0 || s.signs > 0) && is_code(value, &s) {
        return false;
    }
    if escaped() || stands_for_one(value) || is_hash(value) || is_path(value) || is_figure(value) || is_technical(value) {
        return false;
    }
    if letters == 0 && s.signs == 0 {
        return match place {
            Place::Env | Place::Query | Place::Option | Place::Credential | Place::Quoted => true,
            Place::Said => !counts(after),
            Place::Colon => len >= 6 && !counts(after),
            Place::Equals => len >= 6 && !after.starts_with([',', ';']),
            Place::Beside => false,
        };
    }
    let lower = value.to_lowercase();
    let hinted = HINTS.is_match(&lower);
    let quoted = place == Place::Quoted;
    if quoted && (is_code(value, &s) && value.starts_with(['#', '.', '[', ':', '@']) || value.contains("()")) {
        return false;
    }
    if is_reference(value) && (hinted || !matches!(place, Place::Said | Place::Env | Place::Credential) || s.digits == 0) {
        return false;
    }
    // A plain word, and a name of plain words.
    if s.digits == 0 && s.odd == 0 {
        // The capital inside `WinterSun`, not that of `newPassword`.
        let capital_inside = s.inner && value.starts_with(char::is_uppercase) && !value.chars().nth(1).is_some_and(char::is_uppercase) && s.signs == 0 && len >= 8 && !hinted;
        return match place {
            Place::Env | Place::Credential => (s.signs == 0 && s.upper < letters || is_word_chain(value)) && !hinted || capital_inside,
            Place::Quoted => is_word_chain(value) || (s.signs == 0 && s.upper == 0 && s.letters == 0 && !hinted) || capital_inside,
            Place::Said => is_word_chain(value) || capital_inside && !brand(value),
            Place::Colon | Place::Option | Place::Equals | Place::Query => is_word_chain(value) || capital_inside && !after.trim_start_matches(' ').starts_with([',', ';', ')', ']', '}', '=', '|', '[', '<', '(', '{', '.', '&', '"', '`', '\\']),
            Place::Beside => false,
        };
    }
    // Only the sign at its end: "wrong!"
    let core = value.trim_end_matches(['!', '?', '.', ',', ')', '=']);
    let plain = !core.chars().any(|c| !c.is_alphabetic());
    let name = value.chars().all(|c| c.is_alphanumeric() || c == '_');
    // `PWD=IFS= PS1=`
    if plain && s.digits == 0 && value.ends_with('=') {
        return false;
    }
    // `docker_password1`, `DB_PASSWORD_2`
    let snake = name && value.contains('_') && (s.upper == 0 || s.lower == 0);
    match place {
        Place::Env | Place::Credential => !(snake && (hinted || s.lower == 0)),
        Place::Quoted => !(plain && s.digits == 0 && s.upper > 0 && !(value.ends_with('!') && len >= 8 && !hinted)) && !(snake && hinted) && !(plain && len < 6),
        Place::Said => !(plain && s.digits == 0) && !(snake && hinted) && !(s.digits > 0 && s.odd == 0 && hinted && s.upper == 0 && s.signs > 0),
        Place::Beside => {
            let kinds = [s.lower > 0, s.upper > 0, s.digits > 0, s.odd > 0 || value.contains('-')].iter().filter(|&&k| k).count();
            kinds >= 3 && s.digits > 0 && (s.upper > 0 || s.odd > 0) && value.starts_with(char::is_alphanumeric) && !value.contains(',') && len >= 8 && !(name && s.turns < 3) && !hinted
        }
        Place::Colon | Place::Equals | Place::Query | Place::Option => {
            if !name {
                return !(plain && after.starts_with([',', ';', ')'])) && !(hinted && s.odd == 0);
            }
            if snake {
                return false;
            }
            // Letters and digits: scrambled, or a word and a number where no code goes on.
            let stem = lower.trim_end_matches(|c: char| c.is_ascii_digit());
            let digits_at_end = value.len() - value.trim_end_matches(|c: char| c.is_ascii_digit()).len();
            let common = (NAMES.contains(&stem) || hinted) && digits_at_end < 3;
            let as_said = !common && digits_at_end > 0 && !after.starts_with([',', ';', ')', ']', '}', '.', '(', '[']);
            let in_a_list = place == Place::Colon && after.starts_with(", ") && !common && digits_at_end > 0;
            numbered(value) || s.turns >= 3 && !(hinted && place != Place::Query) || (as_said || in_a_list) && s.turns >= 1 && len >= 6
        }
    }
}

/// Letters behind a digit: `tiger42maple`, `Tomcat8080x`, `1sunshine`; not `Asn1Item`.
fn numbered(value: &str) -> bool {
    let letters = value.bytes().filter(u8::is_ascii_alphabetic).count();
    value.len() >= 6 && letters >= 4 && value.as_bytes().windows(2).any(|w| w[0].is_ascii_digit() && w[1].is_ascii_alphabetic() && !(matches!(w[0], b'1' | b'2') && w[1].is_ascii_uppercase()))
}

/// Names of products with a capital inside.
fn brand(value: &str) -> bool {
    matches!(
        value,
        "JavaScript" | "TypeScript" | "PostgreSQL" | "WordPress" | "LastPass" | "KeePass" | "KeePassXC" | "BitWarden" | "LinkedIn" | "FaceBook" | "PowerShell" | "CloudFlare" | "OpenSSL" | "MongoDB" | "MariaDB" | "DynamoDB" | "CoffeeScript" | "NetBeans"
    )
}
