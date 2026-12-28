//! The one list in the user's config that quis changes: `claude_code.exclude_dirs` (`quis folder`).
//!
//! The file is the user's, comments, order, spacing and all. So it is never parsed and written again:
//! the place of one entry is found in the text, and that one stretch is replaced. What can't be found
//! for certain (an anchor, an alias, a tag, a list on several lines with comments in it, a quoted key)
//! isn't touched. Then the result is read as quis reads it, and must hold the same as before except for
//! the list, which must be what was asked for; else nothing is written.
//!
//! A comment beside an entry that goes stays, on a line of its own.

use std::ops::Range;

use serde_yaml::Value;

const SECTION: &str = "claude_code";
const LIST: &str = "exclude_dirs";

/// What a change does to the list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Change<'a> {
    /// Add this folder, last.
    Add(&'a str),
    /// Take out the entry at this place.
    Remove(usize),
}

/// Why the text can't be changed safely, for the user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CannotEdit(pub &'static str);

/// The list as the text holds it (`None` when it isn't a list of strings).
pub fn dirs(text: &str) -> Option<Vec<String>> {
    dirs_of(&serde_yaml::from_str(text).ok()?)
}

fn dirs_of(file: &Value) -> Option<Vec<String>> {
    let list = match file.get(SECTION) {
        None | Some(Value::Null) => return Some(Vec::new()),
        Some(section @ Value::Mapping(_)) => section.get(LIST),
        Some(_) => return None,
    };
    match list {
        None | Some(Value::Null) => Some(Vec::new()),
        Some(Value::Sequence(items)) => items.iter().map(|i| i.as_str().map(str::to_string)).collect(),
        Some(_) => None,
    }
}

/// `text` with `change` made, every byte outside the list as it was.
pub fn edit(text: &str, change: Change) -> Result<String, CannotEdit> {
    const UNREADABLE: CannotEdit = CannotEdit("quis can't read it as YAML");
    let before: Value = serde_yaml::from_str(text).map_err(|_| UNREADABLE)?;
    let mut wanted = dirs_of(&before).ok_or(UNREADABLE)?;
    let has_section = before.get(SECTION).is_some();
    match change {
        Change::Add(dir) => wanted.push(dir.to_string()),
        Change::Remove(at) => {
            if at >= wanted.len() {
                return Err(CannotEdit("the folder isn't in it"));
            }
            wanted.remove(at);
        }
    }
    let count = wanted.len();
    let (range, new) = place(text, change, has_section, if matches!(change, Change::Add(_)) { count - 1 } else { count + 1 })?;
    let after = format!("{}{new}{}", &text[..range.start], &text[range.end..]);
    // The proof: read again, it says the same but for the list, and the list is the one asked for.
    let read: Value = serde_yaml::from_str(&after).map_err(|_| CannotEdit("its form is one quis doesn't edit"))?;
    if dirs_of(&read) != Some(wanted) || without_list(before) != without_list(read) {
        return Err(CannotEdit("its form is one quis doesn't edit"));
    }
    Ok(after)
}

/// The file without the list, and without a section that held nothing else.
fn without_list(mut file: Value) -> Value {
    if file.is_null() {
        file = Value::Mapping(Default::default());
    }
    if let Value::Mapping(map) = &mut file {
        let empty = match map.get_mut(SECTION) {
            Some(Value::Mapping(section)) => {
                section.remove(LIST);
                section.is_empty()
            }
            Some(Value::Null) => true,
            _ => false,
        };
        if empty {
            map.remove(SECTION);
        }
    }
    file
}

/// One line of the text: where it is, its indent, and its content without the line's end.
struct Line<'t> {
    start: usize,
    /// Past its newline.
    end: usize,
    indent: usize,
    text: &'t str,
}

impl Line<'_> {
    /// Nothing but space or a comment.
    fn says_nothing(&self) -> bool {
        let t = self.text.trim_start();
        t.is_empty() || t.starts_with('#')
    }

    /// What stands after `key:` on this line, with its place in the text.
    fn value_of(&self, key: &str) -> Option<(usize, &str)> {
        let rest = self.text[self.indent..].strip_prefix(key)?;
        let value = rest.trim_start_matches([' ', '\t']).strip_prefix(':')?;
        (value.is_empty() || value.starts_with([' ', '\t'])).then(|| (self.start + self.text.len() - value.len(), value))
    }
}

fn lines(text: &str) -> Vec<Line<'_>> {
    let mut start = 0;
    text.split_inclusive('\n')
        .map(|whole| {
            let content = whole.strip_suffix('\n').map_or(whole, |t| t.strip_suffix('\r').unwrap_or(t));
            let line = Line { start, end: start + whole.len(), indent: content.len() - content.trim_start_matches(' ').len(), text: content };
            start = line.end;
            line
        })
        .collect()
}

/// One scalar at the start of `text`: where it ends, or `None` for what isn't a simple one. Within
/// `[…]` (`flow`) a plain one ends at a comma or the closing bracket too.
fn scalar(text: &str, flow: bool) -> Option<usize> {
    let first = text.chars().next()?;
    if first == '"' || first == '\'' {
        let mut chars = text.char_indices().skip(1).peekable();
        while let Some((i, c)) = chars.next() {
            match c {
                '\\' if first == '"' => {
                    chars.next();
                }
                '\'' if first == '\'' && chars.peek().is_some_and(|(_, n)| *n == '\'') => {
                    chars.next();
                }
                c if c == first => return Some(i + 1),
                _ => {}
            }
        }
        return None;
    }
    // An alias, an anchor, a tag, a block scalar, a nested list or mapping, …
    if "&*!|>%@`{}[],#?-".contains(first) || first.is_whitespace() {
        return None;
    }
    let mut end = 0;
    let mut space = false;
    for (i, c) in text.char_indices() {
        match c {
            '\n' | '\r' => break,
            '#' if space => break,
            ',' | ']' | '[' | '{' | '}' if flow => break,
            _ => {}
        }
        space = c == ' ' || c == '\t';
        if !space {
            end = i + c.len_utf8();
        }
    }
    Some(end)
}

/// The comment that is all there is in `rest`, `Some("")` for nothing at all; `None` when there is
/// something else.
fn only_comment(rest: &str) -> Option<&str> {
    let trimmed = rest.trim_start_matches([' ', '\t']);
    if trimmed.is_empty() {
        Some("")
    } else {
        (trimmed.starts_with('#') && (trimmed.len() < rest.len())).then_some(trimmed)
    }
}

/// A folder as an entry is written: as it is when nothing in it means anything to YAML, else quoted.
fn written(dir: &str) -> String {
    let plain = dir.starts_with('/') && dir.bytes().all(|b| b.is_ascii_alphanumeric() || b"/._-+@".contains(&b));
    if plain {
        dir.to_string()
    } else {
        // A JSON string is a YAML one.
        serde_json::to_string(dir).expect("a string")
    }
}

/// Where the text changes, and what comes there. `count`: how many entries the list has.
fn place(text: &str, change: Change, has_section: bool, count: usize) -> Result<(Range<usize>, String), CannotEdit> {
    let all = lines(text);
    let nl = if all.first().is_some_and(|l| text[l.start..l.end].ends_with("\r\n")) { "\r\n" } else { "\n" };
    let after_line = |line: &Line, new: String| {
        // A last line without a newline gets one first, and the new last line has none, as before.
        if text[line.start..line.end].ends_with('\n') {
            (line.end..line.end, new)
        } else {
            (line.end..line.end, format!("{nl}{}", new.trim_end_matches(['\r', '\n'])))
        }
    };
    let sections: Vec<usize> = (0..all.len()).filter(|&i| all[i].indent == 0 && all[i].value_of(SECTION).is_some()).collect();
    if !has_section && sections.is_empty() {
        let Change::Add(dir) = change else { return Err(CannotEdit("the folder isn't in it")) };
        let new = format!("{SECTION}:{nl}  {LIST}:{nl}    - {}{nl}", written(dir));
        let end = text.len()..text.len();
        return Ok(match text {
            "" => (end, new),
            t if t.ends_with('\n') => (end, format!("{nl}{new}")),
            _ => (end, format!("{nl}{nl}{new}")),
        });
    }
    let &[section] = &sections[..] else {
        return Err(CannotEdit("its claude_code section is written in a form quis doesn't edit"));
    };
    if only_comment(all[section].value_of(SECTION).expect("found by it").1).is_none() {
        return Err(CannotEdit("its claude_code section is written on one line"));
    }
    // The section's lines: up to the next that says something at the margin.
    let body: Vec<&Line> = all[section + 1..].iter().take_while(|l| l.says_nothing() || l.indent > 0).filter(|l| !l.says_nothing()).collect();
    let Some(child) = body.first().map(|l| l.indent) else {
        let Change::Add(dir) = change else { return Err(CannotEdit("the folder isn't in it")) };
        return Ok(after_line(&all[section], format!("  {LIST}:{nl}    - {}{nl}", written(dir))));
    };
    let lists: Vec<usize> = (0..body.len()).filter(|&i| body[i].indent == child && body[i].value_of(LIST).is_some()).collect();
    let &[list] = &lists[..] else {
        return Err(CannotEdit("its claude_code section is written in a form quis doesn't edit"));
    };
    let (at, value) = body[list].value_of(LIST).expect("found by it");
    if only_comment(value).is_none() {
        let open = at + (value.len() - value.trim_start_matches([' ', '\t']).len());
        return in_brackets(text, open, change, count);
    }
    // One entry a line, under the key.
    let of_list: Vec<&&Line> = body[list + 1..]
        .iter()
        .take_while(|l| l.indent > child || (l.indent == child && l.text[l.indent..].starts_with('-')))
        .collect();
    let deep = of_list.first().map_or(child * 2, |l| l.indent);
    let mut entries = Vec::new();
    for line in &of_list {
        let entry = line.text[line.indent..].strip_prefix('-').filter(|e| line.indent == deep && e.starts_with([' ', '\t']));
        let entry = entry.map(|e| e.trim_start_matches([' ', '\t']));
        let comment = entry.and_then(|e| only_comment(&e[scalar(e, false)?..]));
        entries.push((line, comment.ok_or(CannotEdit("one of its entries is written in a form quis doesn't edit"))?));
    }
    if entries.len() != count {
        return Err(CannotEdit("its list is written in a form quis doesn't edit"));
    }
    match change {
        Change::Add(dir) => {
            let last = entries.last().map_or(body[list], |(line, _)| line);
            Ok(after_line(last, format!("{}- {}{nl}", " ".repeat(deep), written(dir))))
        }
        Change::Remove(at) => {
            let (line, comment) = entries[at];
            if comment.is_empty() {
                Ok((line.start..line.end, String::new()))
            } else {
                // The entry goes, its comment stays where the entry was.
                let from = line.start + line.indent;
                Ok((from..line.start + line.text.len() - comment.len(), String::new()))
            }
        }
    }
}

/// The change in a list written `[a, b]`, whose bracket opens at `open`.
fn in_brackets(text: &str, open: usize, change: Change, count: usize) -> Result<(Range<usize>, String), CannotEdit> {
    const FORM: CannotEdit = CannotEdit("its list is written in a form quis doesn't edit");
    let space = |at: usize| at + text[at..].len() - text[at..].trim_start().len();
    if !text[open..].starts_with('[') {
        return Err(FORM);
    }
    let mut entries: Vec<Range<usize>> = Vec::new();
    let mut at = space(open + 1);
    while !text[at..].starts_with(']') {
        let end = at + scalar(&text[at..], true).filter(|n| *n > 0).ok_or(FORM)?;
        entries.push(at..end);
        at = space(end);
        if text[at..].starts_with(',') {
            at = space(at + 1);
        } else if !text[at..].starts_with(']') {
            return Err(FORM);
        }
    }
    if entries.len() != count {
        return Err(FORM);
    }
    Ok(match change {
        Change::Add(dir) => match entries.last() {
            Some(last) => (last.end..last.end, format!(", {}", written(dir))),
            None => (open + 1..open + 1, written(dir)),
        },
        Change::Remove(i) => match (entries.get(i + 1), i.checked_sub(1).map(|p| &entries[p])) {
            (Some(next), _) => (entries[i].start..next.start, String::new()),
            (None, Some(previous)) => (previous.end..entries[i].end, String::new()),
            (None, None) => (entries[i].clone(), String::new()),
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `before` with `change` is `after`, to the byte.
    #[track_caller]
    fn is(before: &str, change: Change, after: &str) {
        let got = edit(before, change);
        assert_eq!(got.as_deref(), Ok(after), "{before:?}");
    }

    #[track_caller]
    fn refused(before: &str, change: Change) {
        let got = edit(before, change);
        assert!(got.is_err(), "{before:?} became {got:?}");
    }

    const NEW: Change = Change::Add("/srv/new");

    #[test]
    fn a_file_without_the_section() {
        is("", NEW, "claude_code:\n  exclude_dirs:\n    - /srv/new\n");
        is("# mine\n", NEW, "# mine\n\nclaude_code:\n  exclude_dirs:\n    - /srv/new\n");
        is("names: true\n", NEW, "names: true\n\nclaude_code:\n  exclude_dirs:\n    - /srv/new\n");
        is("names: true", NEW, "names: true\n\nclaude_code:\n  exclude_dirs:\n    - /srv/new\n");
        is("names: true\r\n", NEW, "names: true\r\n\r\nclaude_code:\r\n  exclude_dirs:\r\n    - /srv/new\r\n");
        refused("names: true\n", Change::Remove(0));
    }

    #[test]
    fn a_section_without_the_list() {
        is("claude_code:\nnames: true\n", NEW, "claude_code:\n  exclude_dirs:\n    - /srv/new\nnames: true\n");
        is("claude_code: # later\n  # nothing yet\n", NEW, "claude_code: # later\n  exclude_dirs:\n    - /srv/new\n  # nothing yet\n");
        is("claude_code:", NEW, "claude_code:\n  exclude_dirs:\n    - /srv/new");
        is("claude_code:\n    exclude_dirs:  # none\nnames: true\n", NEW, "claude_code:\n    exclude_dirs:  # none\n        - /srv/new\nnames: true\n");
        is("claude_code:\n  exclude_dirs:", NEW, "claude_code:\n  exclude_dirs:\n    - /srv/new");
    }

    const BLOCK: &str = "\
# My quis.
fail_mode: closed   # never open

claude_code:
  # Folders where quis broke my work.
  exclude_dirs:
    - /srv/jane/bloom      # the tests, 2026-12
    # the next two are old
    - \"/srv/jane/it's old\"
    -   '/srv/jane/a # b'

# Terms.
custom_terms:
  - { value: Plover, category: BIRD }
";

    #[test]
    fn one_entry_a_line() {
        let after = BLOCK.replace("a # b'\n", "a # b'\n    - /srv/new\n");
        is(BLOCK, NEW, &after);
        is(&after, Change::Remove(3), BLOCK);
        is(BLOCK, Change::Remove(1), &BLOCK.replace("    - \"/srv/jane/it's old\"\n", ""));
        is(BLOCK, Change::Remove(2), &BLOCK.replace("    -   '/srv/jane/a # b'\n", ""));
        // The comment beside it stays.
        is(BLOCK, Change::Remove(0), &BLOCK.replace("- /srv/jane/bloom      # the tests", "# the tests"));
        refused(BLOCK, Change::Remove(3));
    }

    #[test]
    fn the_last_line_has_no_newline() {
        is("claude_code:\n  exclude_dirs:\n    - /a", NEW, "claude_code:\n  exclude_dirs:\n    - /a\n    - /srv/new");
        is("claude_code:\n  exclude_dirs:\n    - /a\n    - /b", Change::Remove(1), "claude_code:\n  exclude_dirs:\n    - /a\n");
        is("claude_code:\n  exclude_dirs:\n    - /a", Change::Remove(0), "claude_code:\n  exclude_dirs:\n");
        is("claude_code:\r\n  exclude_dirs:\r\n    - /a", NEW, "claude_code:\r\n  exclude_dirs:\r\n    - /a\r\n    - /srv/new");
    }

    #[test]
    fn entries_as_deep_as_the_key_and_what_follows_them() {
        is("claude_code:\n  exclude_dirs:\n  - /a\n\nnames: true\n", NEW, "claude_code:\n  exclude_dirs:\n  - /a\n  - /srv/new\n\nnames: true\n");
        is("claude_code:\n  exclude_dirs:\n  - /a\nnames: true\n", Change::Remove(0), "claude_code:\n  exclude_dirs:\nnames: true\n");
    }

    #[test]
    fn a_number_sign_within_a_name_and_the_words_deeper_down() {
        is("claude_code:\n  exclude_dirs:\n    - /f#g  # why\n", Change::Remove(0), "claude_code:\n  exclude_dirs:\n    # why\n");
        is("claude_code:\n  exclude_dirs: [/f#g, /a]\n", Change::Remove(1), "claude_code:\n  exclude_dirs: [/f#g]\n");
        // A key of a quis to come, with the list's name under it.
        let text = "claude_code:\n  later:\n    exclude_dirs: [/x]\n  exclude_dirs: [/a]\n";
        is(text, NEW, &text.replace("[/a]", "[/a, /srv/new]"));
    }

    #[test]
    fn a_list_in_brackets() {
        let line = |list: &str| format!("a: 1\nclaude_code:\n  exclude_dirs: {list}  # mine\nnames: true\n");
        for (before, change, after) in [
            ("[]", NEW, "[/srv/new]"),
            ("[ ]", NEW, "[/srv/new ]"),
            ("[/a, \"/b, c\"]", NEW, "[/a, \"/b, c\", /srv/new]"),
            ("[ /a , ]", NEW, "[ /a, /srv/new , ]"),
            ("[/a]", Change::Remove(0), "[]"),
            ("[/a, '/b''s', /c]", Change::Remove(0), "['/b''s', /c]"),
            ("[/a, '/b''s', /c]", Change::Remove(1), "[/a, /c]"),
            ("[/a, '/b''s', /c]", Change::Remove(2), "[/a, '/b''s']"),
            ("[/a, \"/b\\\"]\"]", Change::Remove(0), "[\"/b\\\"]\"]"),
        ] {
            is(&line(before), change, &line(after));
        }
        is(&line("[\n    /a,\n    /b\n  ]"), NEW, &line("[\n    /a,\n    /b, /srv/new\n  ]"));
        is(&line("[\n    /a,\n    /b\n  ]"), Change::Remove(0), &line("[\n    /b\n  ]"));
    }

    #[test]
    fn a_folder_with_an_odd_name_is_quoted() {
        for dir in ["/srv/a b", "/srv/it's", "/srv/x: y", "/srv/a # b", "/srv/\"q\"", "/srv/back\\slash", "/srv/é", "/srv/[x], {y}", "/srv/~", "/srv/%41"] {
            for before in ["", "claude_code:\n  exclude_dirs: [/a]\n", "claude_code:\n  exclude_dirs:\n    - /a\n"] {
                let after = edit(before, Change::Add(dir)).unwrap();
                assert_eq!(dirs(&after).unwrap().last().unwrap(), dir);
                let last = dirs(&after).unwrap().len() - 1;
                let back = edit(&after, Change::Remove(last)).unwrap();
                assert_eq!(dirs(&back), dirs(before));
            }
        }
    }

    #[test]
    fn what_it_does_not_follow_is_left_alone() {
        for before in [
            "claude_code: {exclude_dirs: [/a]}\n",
            "claude_code: {}\n",
            "claude_code: ~\n",
            "{claude_code: {exclude_dirs: [/a]}}\n",
            "\"claude_code\":\n  exclude_dirs: [/a]\n",
            "claude_code:\n  \"exclude_dirs\": [/a]\n",
            "claude_code:\n  exclude_dirs: ~\n",
            "claude_code:\n  exclude_dirs: &x [/a]\n",
            "claude_code:\n  exclude_dirs: &x\n    - /a\n",
            "x: &x [/a]\nclaude_code:\n  exclude_dirs: *x\n",
            "claude_code:\n  exclude_dirs:\n    - &a /a\n",
            "claude_code:\n  exclude_dirs:\n    - !!str /a\n",
            "claude_code:\n  exclude_dirs:\n    - >-\n      /a\n",
            "claude_code:\n  exclude_dirs:\n    - /a\n      b\n",
            "claude_code:\n  exclude_dirs:\n    -\n      /a\n",
            "claude_code:\n  exclude_dirs: [/a, # one\n    /b]\n",
            "  names: true\n",
            "- a\n",
            "names: [\n",
            "names: true\n...\n",
            "claude_code:\n  exclude_dirs:\n    - 12\n",
            // The words in another place.
            "x: |\n  claude_code:\n    exclude_dirs:\n      - /a\nclaude_code: {}\n",
            "note: |+\n  text\n\n",
        ] {
            refused(before, NEW);
        }
        // The words in another place, and the list where it belongs.
        let text = "note: |\n  claude_code:\n    exclude_dirs: [/x]\nclaude_code:\n  exclude_dirs: [/a]\n";
        is(text, NEW, &text.replace("[/a]", "[/a, /srv/new]"));
    }

    /// Thousands of files put together at random: a change is made to the byte, or not at all.
    #[test]
    fn whatever_the_file_only_the_list_changes() {
        let mut state = 0x2545_f491_4f6c_dd1du64;
        let mut pick = |n: usize| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state % n as u64) as usize
        };
        let around = ["", "# a comment\n", "\n", "names: true  # yes\n", "custom_terms:\n  - { value: \"a: b\", category: X }\n", "note: |\n  - /a\n  exclude_dirs: x\n",
                      "text: \"one\n  two # three\"\n", "remote:\n  url: https://x.example\n\n\n", "x: >\n\n  folded\n\n"];
        let entries = ["/a", "\"/b c\"", "'/d''e'", "/f#g", "\"/h \\\"i\\\"\"", "/j k"];
        let ends = ["", "  # why", "\t# tab", " "];
        let (mut made, mut left) = (0, 0);
        for _ in 0..20_000 {
            let mut text = String::new();
            (0..pick(3)).for_each(|_| text.push_str(around[pick(around.len())]));
            let n = pick(4);
            let mut listed: Vec<&str> = (0..n).map(|_| entries[pick(entries.len())]).collect();
            listed.dedup();
            match pick(4) {
                0 => {}
                1 => {
                    text.push_str("claude_code:\n  exclude_dirs: [");
                    text.push_str(&listed.join([", ", ",", " ,  "][pick(3)]));
                    text.push_str(["]\n", " ]  # end\n"][pick(2)]);
                }
                _ => {
                    text.push_str(["claude_code:\n", "claude_code:   # quis\n\n", "claude_code :\n"][pick(3)]);
                    text.push_str(["  exclude_dirs:\n", "  # here\n  exclude_dirs:  # list\n"][pick(2)]);
                    let indent = ["  ", "    ", "   "][pick(3)];
                    for e in &listed {
                        if pick(4) == 0 {
                            text.push_str(["\n", "    # between\n", "# at the margin\n"][pick(3)]);
                        }
                        text.push_str(&format!("{indent}-{}{e}{}\n", [" ", "   "][pick(2)], ends[pick(ends.len())]));
                    }
                }
            }
            (0..pick(3)).for_each(|_| text.push_str(around[pick(around.len())]));
            if pick(5) == 0 {
                text.truncate(text.trim_end_matches('\n').len());
            }
            if pick(6) == 0 {
                text = text.replace('\n', "\r\n");
            }
            let Some(before) = dirs(&text) else { continue };
            let change = if before.is_empty() || pick(2) == 0 { Change::Add(["/new", "/new one"][pick(2)]) } else { Change::Remove(pick(before.len())) };
            let Ok(after) = edit(&text, change) else {
                left += 1;
                continue;
            };
            made += 1;
            // What is gone and what is new are one stretch each, and every comment is still there.
            let head = text.bytes().zip(after.bytes()).take_while(|(a, b)| a == b).count();
            let tail = text.bytes().rev().zip(after.bytes().rev()).take_while(|(a, b)| a == b).count().min(text.len().min(after.len()) - head);
            let gone = &text.as_bytes()[head..text.len() - tail];
            let new = &after.as_bytes()[head..after.len() - tail];
            let gone = String::from_utf8_lossy(gone);
            match change {
                Change::Add(_) => assert!(gone.is_empty(), "{text:?} lost {gone:?}"),
                Change::Remove(_) => assert!(new.is_empty() && !gone.contains(" #") && !gone.contains("\t#"), "{text:?} lost {gone:?}"),
            }
        }
        assert!(made > 10_000 && left < made / 4, "{made} made, {left} left alone");
    }
}
