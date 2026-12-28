//! Code mode's script, read as far as quis knows what it does. It is known only if the whole of it is this and nothing
//! else: an optional `// @exec:` line, then statements `[const|let NAME =] await tools.exec_command({…});`, the same for
//! `tools.apply_patch('…')`, `text(NAME.output);` and `text(NAME);` (both also with `?? '…'` behind them), every value
//! written out. Everything else isn't read:
//! `store("k", "SECRET_2")` names no tool, and another script sends what it kept.

use serde_json::{Map, Value};

/// The commands that `script` hands to `exec_command`, in order; `None` for a script quis can't read.
pub(super) fn commands(script: &str) -> Option<Vec<Map<String, Value>>> {
    let script = match script.strip_prefix("// @exec:") {
        Some(rest) => rest.split_once('\n').map_or("", |(_, rest)| rest),
        None => script,
    };
    // JavaScript ends a line at each of these, and quis at one of them.
    if script.contains(['\r', '\u{2028}', '\u{2029}', '\u{feff}']) {
        return None;
    }
    let mut r = Reader { s: script.chars().collect(), i: 0 };
    let mut found = Vec::new();
    loop {
        r.blanks();
        if r.i == r.s.len() {
            return Some(found);
        }
        r.statement(&mut found)?;
        // Its end: a `;`, a line's, or the script's.
        let lines = r.blanks();
        if !r.takes(";") && !lines && r.i < r.s.len() {
            return None;
        }
    }
}

struct Reader {
    s: Vec<char>,
    i: usize,
}

impl Reader {
    /// Past white space; whether a line ended in it.
    fn blanks(&mut self) -> bool {
        let from = self.i;
        while self.s.get(self.i).is_some_and(|c| matches!(c, ' ' | '\t' | '\n')) {
            self.i += 1;
        }
        self.s[from..self.i].contains(&'\n')
    }

    /// Past `what`, if it stands here.
    fn takes(&mut self, what: &str) -> bool {
        let here = what.chars().enumerate().all(|(n, c)| self.s.get(self.i + n) == Some(&c));
        if here {
            self.i += what.chars().count();
        }
        here
    }

    fn expects(&mut self, what: &str) -> Option<()> {
        self.blanks();
        self.takes(what).then_some(())
    }

    fn word(&mut self) -> Option<String> {
        let from = self.i;
        while self.s.get(self.i).is_some_and(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '$')) {
            self.i += 1;
        }
        let word: String = self.s[from..self.i].iter().collect();
        word.starts_with(|c: char| !c.is_ascii_digit()).then_some(word)
    }

    fn name(&mut self) -> Option<String> {
        // A name of its own must not take the place of one that this reader goes by.
        self.blanks();
        self.word().filter(|w| !matches!(w.as_str(), "tools" | "text" | "await" | "const" | "let" | "globalThis" | "undefined"))
    }

    fn statement(&mut self, found: &mut Vec<Map<String, Value>>) -> Option<()> {
        let mut word = self.word()?;
        if word == "const" || word == "let" {
            self.name()?;
            self.expects("=")?;
            self.blanks();
            word = self.word()?;
        }
        if word == "text" {
            self.expects("(")?;
            self.name()?;
            if self.takes(".") {
                (self.word()? == "output").then_some(())?;
            }
            self.blanks();
            if self.takes("??") || self.takes("||") {
                self.blanks();
                matches!(self.s.get(self.i), Some('\'' | '"' | '`')).then_some(())?;
                self.string()?;
            }
            return self.expects(")");
        }
        (word == "await").then_some(())?;
        self.blanks();
        (self.word()? == "tools").then_some(())?;
        self.expects(".")?;
        match self.word()?.as_str() {
            "exec_command" => {
                self.expects("(")?;
                self.blanks();
                let Value::Object(arguments) = self.value(0)? else { return None };
                self.expects(")")?;
                found.push(arguments);
            }
            "apply_patch" => {
                self.expects("(")?;
                self.blanks();
                self.value(0)?.is_string().then_some(())?;
                self.expects(")")?;
            }
            _ => return None,
        }
        Some(())
    }

    fn value(&mut self, depth: usize) -> Option<Value> {
        (depth < 4).then_some(())?;
        match *self.s.get(self.i)? {
            '\'' | '"' | '`' => self.string().map(Value::String),
            '{' => {
                self.i += 1;
                let mut map = Map::new();
                loop {
                    self.blanks();
                    if self.takes("}") {
                        return Some(Value::Object(map));
                    }
                    let key = if matches!(self.s.get(self.i), Some('\'' | '"')) { self.string()? } else { self.word()? };
                    self.expects(":")?;
                    self.blanks();
                    let value = self.value(depth + 1)?;
                    // The last of two counts, and `__proto__` is none.
                    (key != "__proto__" && map.insert(key, value).is_none()).then_some(())?;
                    self.blanks();
                    if !self.takes(",") {
                        self.expects("}")?;
                        return Some(Value::Object(map));
                    }
                }
            }
            '[' => {
                self.i += 1;
                let mut items = Vec::new();
                loop {
                    self.blanks();
                    if self.takes("]") {
                        return Some(Value::Array(items));
                    }
                    items.push(self.value(depth + 1)?);
                    self.blanks();
                    if !self.takes(",") {
                        self.expects("]")?;
                        return Some(Value::Array(items));
                    }
                }
            }
            c if c.is_ascii_digit() => {
                let from = self.i;
                while self.s.get(self.i).is_some_and(char::is_ascii_digit) {
                    self.i += 1;
                }
                let digits: String = self.s[from..self.i].iter().collect();
                (digits == "0" || !digits.starts_with('0')).then_some(())?;
                digits.parse::<u64>().ok().map(Value::from)
            }
            _ => match self.word()?.as_str() {
                "true" => Some(Value::Bool(true)),
                "false" => Some(Value::Bool(false)),
                "null" => Some(Value::Null),
                _ => None,
            },
        }
    }

    fn string(&mut self) -> Option<String> {
        let by = self.s[self.i];
        self.i += 1;
        let mut out = String::new();
        loop {
            let c = *self.s.get(self.i)?;
            self.i += 1;
            match c {
                c if c == by => return Some(out),
                '\n' if by != '`' => return None,
                '$' if by == '`' && self.s.get(self.i) == Some(&'{') => return None,
                '\\' => {
                    let c = *self.s.get(self.i)?;
                    self.i += 1;
                    match c {
                        'n' => out.push('\n'),
                        't' => out.push('\t'),
                        '\\' | '\'' | '"' | '`' | '$' | '/' => out.push(c),
                        'u' => {
                            let hex: String = self.s.get(self.i..self.i + 4)?.iter().collect();
                            self.i += 4;
                            let n = hex.bytes().all(|b| b.is_ascii_hexdigit()).then(|| u32::from_str_radix(&hex, 16).ok()).flatten()?;
                            out.push(char::from_u32(n)?);
                        }
                        _ => return None,
                    }
                }
                c => out.push(c),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cmds(script: &str) -> Option<Vec<String>> {
        commands(script).map(|all| all.iter().map(|c| c["cmd"].as_str().unwrap().to_string()).collect())
    }

    #[test]
    fn a_script_of_plain_commands_is_read() {
        let one = |s: &str| Some(vec![s.to_string()]);
        assert_eq!(cmds("const r = await tools.exec_command({cmd: \"echo 'a' > b\"});\ntext(r.output);\n"), one("echo 'a' > b"));
        assert_eq!(cmds("// @exec: {\"yield_time_ms\": 1000}\nconst r = await tools.exec_command({\"cmd\": 'ls', yield_time_ms: 1000, tty: false,})\ntext(r)"), one("ls"));
        assert_eq!(cmds("await tools.exec_command({cmd: `cat > a <<'EOF'\nx\nEOF`});"), one("cat > a <<'EOF'\nx\nEOF"));
        assert_eq!(cmds("let a = await tools.exec_command({cmd: 'a\\n\\u0041'}); let b = await tools.exec_command({cmd: 'b'}); text(b.output)"), Some(vec!["a\nA".into(), "b".into()]));
        assert_eq!(cmds("await tools.apply_patch('*** Begin Patch\\n+K=1\\n*** End Patch');"), Some(vec![]));
        assert_eq!(cmds("const r = await tools.exec_command({cmd: 'a'});\ntext(r.output ?? \"written\"); text(r || '')"), one("a"));
        assert_eq!(cmds(""), Some(vec![]));
    }

    #[test]
    fn anything_else_is_not_read() {
        for script in [
            "store('k', 'SECRET_2')",
            "text(load('k'))",
            "globalThis['to'+'ols'].exec_command({cmd: 'x'})",
            "const r = await tools.exec_command({cmd: 'a' + 'b'});",
            "const r = await tools.exec_command({cmd: `a ${b}`});",
            "const r = await tools.exec_command({cmd: x});",
            "const r = await tools['exec_command']({cmd: 'a'});",
            "const r = await tools.write_stdin({chars: 'a'});",
            "const r = await tools.mcp__x__y({a: 'a'});",
            "const tools = await tools.exec_command({cmd: 'a'});",
            "const {a} = await tools.exec_command({cmd: 'a'});",
            "const r = tools.exec_command({cmd: 'a'});",
            "const r = await tools.exec_command({cmd: 'a', cmd: 'b'});",
            "const r = await tools.exec_command({cmd: 'a'}, 1);",
            "const r = await tools.exec_command({cmd: 'a'}).then(x);",
            "const r = await tools.exec_command({cmd: 'a'}) text(r)",
            "const r = await tools.exec_command({cmd: 'a\\x41'});",
            "const r = await tools.exec_command({...x, cmd: 'a'});",
            "const r = await tools.exec_command({cmd: 'a'}); // done",
            "const r = await tools.exec_command({cmd: 'a'});\u{2028}x()",
            "text('SECRET_2')",
            "text(r.output.x)",
            "text(r.output ?? x())",
            "text(r.output ?? `${x()}`)",
            "for (;;) {}",
            "await tools.exec_command({cmd: 'a'",
            "await tools.apply_patch(`${x}`);",
            "// a comment\nfoo()",
        ] {
            assert_eq!(commands(script), None, "{script}");
        }
    }
}
