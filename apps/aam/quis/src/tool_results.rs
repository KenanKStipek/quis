//! What a model reads in a tool's result, for those who judge one: the plugin's `PostToolUse` hook and the mod's sidecar.
//! Claude Code turns a result into text for the model: an MCP result's fields, their names and addresses included. So every
//! string is read, and in an MCP result every name of a field too, but what only says what a block is, for the client
//! ([`says_what_it_is`]), and binary data ([`is_base64_data`]).

use std::collections::{HashMap, HashSet};

use serde_json::{Map, Value};

/// Reads the texts of a result, and says what goes on in their place.
pub(crate) trait Reader {
    /// What goes on instead of `text`; `None`: `text` itself.
    fn text(&mut self, text: &str) -> Option<String>;
    /// Whether nothing would go on instead of any of `names`, one a line. A shortcut, so that many names cost one judgment.
    fn passes(&mut self, names: &str) -> bool;
}

/// The names of an MCP result's and its blocks' own fields, which the client needs and every result has.
const KNOWN_NAMES: &[&str] = &[
    "_meta", "annotations", "audience", "blob", "content", "data", "description", "icons", "id", "isError", "lastModified", "meta", "mimeType", "name",
    "priority", "resource", "size", "source", "structuredContent", "text", "title", "tool_use_id", "type", "uri",
];

/// Keys that hold a MIME type.
const MIME_KEYS: &[&str] = &["mimeType", "mime_type", "mediaType", "media_type", "contentType", "content_type"];

/// Keys that hold the payload next to a MIME type or encoding.
const PAYLOAD_KEYS: &[&str] = &["data", "content", "bytes", "base64", "image_data"];

/// Names are judged together up to this many bytes.
const NAMES_AT_ONCE: usize = 64 * 1024;

/// MIME types whose content is text a model reads (SVG is XML, so text).
fn is_text_mime(mime: &str) -> bool {
    let m = mime.to_ascii_lowercase();
    m.starts_with("text/")
        || ["json", "xml", "yaml", "javascript", "ecmascript", "toml", "csv", "x-sh", "graphql", "markdown", "sql"]
            .iter()
            .any(|t| m.contains(t))
}

/// Whether `mime` is written as a MIME type is: `text/plain; charset=utf-8`.
fn is_mime(mime: &str) -> bool {
    let word = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b".+_-*".contains(&b));
    let mut parts = mime.split(';');
    let kind = parts.next().and_then(|kind| kind.trim().split_once('/'));
    mime.len() <= 100
        && kind.is_some_and(|(a, b)| word(a) && word(b))
        && parts.all(|p| p.trim().split_once('=').is_some_and(|(name, value)| word(name) && word(value)))
}

/// Whether the `value` of `key` only says what a block is, or which call it answers, as the client reads it: a type by a
/// type's name, a MIME type, an encoding, a tool call's id. Anything else there is text.
fn says_what_it_is(key: &str, value: &str) -> bool {
    match key {
        "type" => aam_core::pipeline::shape_name(value) == value,
        "encoding" => value.len() <= 16 && value.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'),
        "tool_use_id" => value.len() <= 128 && value.bytes().all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b)),
        _ => MIME_KEYS.contains(&key) && is_mime(value),
    }
}

/// Whether `text` is binary data written as base64, a `data:` URL of it included: one line, or lines of one length but for
/// the last. Words on lines of their own are made of the same letters.
pub(crate) fn is_base64_data(text: &str) -> bool {
    let data = text.strip_prefix("data:").and_then(|url| url.split_once(";base64,")).filter(|(mime, _)| is_mime(mime)).map_or(text, |(_, data)| data);
    let mut lines = data.trim_end_matches(['\r', '\n']).split('\n').map(|line| line.trim_end_matches('\r'));
    let first = lines.next().unwrap_or("");
    let lines: Vec<&str> = lines.collect();
    let base64 = |line: &str| line.bytes().all(|b| b.is_ascii_alphanumeric() || b"+/=-_".contains(&b));
    base64(first)
        && match lines.split_last() {
            None => true,
            Some((last, middle)) => {
                first.len() >= 32 && base64(last) && last.len() <= first.len() && middle.iter().all(|line| line.len() == first.len() && base64(line))
            }
        }
}

/// Every text of an MCP result, and the names of its fields. Its binary data comes back byte for byte, where it is base64:
/// `blob`; the payload ([`PAYLOAD_KEYS`]) of an image, audio or video block, of a base64 source (Anthropic image and document
/// blocks), or next to a binary MIME type or a base64 encoding; and `text` next to a MIME type that is not text.
pub(crate) fn read_mcp(value: &mut Value, reader: &mut dyn Reader) {
    read_values(value, reader);
    read_names(value, reader);
}

/// [`read_mcp`] but for the names, where they are the tool's own.
pub(crate) fn read_values(value: &mut Value, reader: &mut dyn Reader) {
    read_in(value, false, reader);
}

fn read_in(value: &mut Value, in_media: bool, reader: &mut dyn Reader) {
    match value {
        Value::String(text) => read_string(text, reader),
        Value::Array(items) => items.iter_mut().for_each(|v| read_in(v, in_media, reader)),
        Value::Object(map) => {
            let kind = map.get("type").and_then(Value::as_str).unwrap_or("");
            let mime = MIME_KEYS.iter().find_map(|k| map.get(*k).and_then(Value::as_str)).map(str::to_string);
            let base64 = kind == "base64" || map.get("encoding").and_then(Value::as_str) == Some("base64");
            let in_media = in_media || matches!(kind, "image" | "audio" | "video");
            let binary_mime = mime.as_deref().is_some_and(|m| {
                let m = m.to_ascii_lowercase();
                m.starts_with("image/") || m.starts_with("audio/") || m.starts_with("video/") || !is_text_mime(&m)
            });
            let binary_payload = in_media || base64 || binary_mime;
            let binary_text = mime.as_deref().is_some_and(|m| !is_text_mime(m));
            for (key, v) in map.iter_mut() {
                let payload = key == "blob" || (PAYLOAD_KEYS.contains(&key.as_str()) && binary_payload) || (key == "text" && binary_text);
                match v {
                    Value::String(text) if (payload && is_base64_data(text)) || says_what_it_is(key, text) => {}
                    v => read_in(v, in_media, reader),
                }
            }
        }
        _ => {}
    }
}

fn read_string(text: &mut String, reader: &mut dyn Reader) {
    if let Some(new) = reader.text(text) {
        *text = new;
    }
}

/// The string at `path` under `value` (`*` = every array item).
pub(crate) fn read_path(value: &mut Value, path: &[&str], reader: &mut dyn Reader) {
    match path.split_first() {
        None => {
            if let Value::String(text) = value {
                read_string(text, reader)
            }
        }
        Some((&"*", rest)) => {
            if let Value::Array(items) = value {
                items.iter_mut().for_each(|v| read_path(v, rest, reader));
            }
        }
        Some((key, rest)) => {
            if let Some(next) = value.get_mut(*key) {
                read_path(next, rest, reader);
            }
        }
    }
}

/// The names of the fields in `value` but [`KNOWN_NAMES`], each once: a name that something else goes on for is replaced
/// everywhere in it. No field is lost: two that become one name are told apart by a number.
pub(crate) fn read_names(value: &mut Value, reader: &mut dyn Reader) {
    let (mut names, mut seen) = (Vec::new(), HashSet::new());
    collect_names(value, &mut names, &mut seen);
    let mut new_names: HashMap<String, String> = HashMap::new();
    let mut rest = &names[..];
    while !rest.is_empty() {
        let mut bytes = 0;
        let n = rest.iter().take_while(|name| {
            bytes += name.len() + 1;
            bytes <= NAMES_AT_ONCE
        });
        let (some, more) = rest.split_at(n.count().max(1));
        rest = more;
        if !reader.passes(&some.join("\n")) {
            new_names.extend(some.iter().filter_map(|name| Some((name.to_string(), reader.text(name)?))));
        }
    }
    if !new_names.is_empty() {
        rename(value, &new_names);
    }
}

fn collect_names<'v>(value: &'v Value, names: &mut Vec<&'v str>, seen: &mut HashSet<&'v str>) {
    match value {
        Value::Array(items) => items.iter().for_each(|v| collect_names(v, names, seen)),
        Value::Object(map) => {
            for (name, v) in map {
                if !KNOWN_NAMES.contains(&name.as_str()) && seen.insert(name) {
                    names.push(name);
                }
                collect_names(v, names, seen);
            }
        }
        _ => {}
    }
}

fn rename(value: &mut Value, new_names: &HashMap<String, String>) {
    match value {
        Value::Array(items) => items.iter_mut().for_each(|v| rename(v, new_names)),
        Value::Object(map) => {
            map.values_mut().for_each(|v| rename(v, new_names));
            if !map.keys().any(|name| new_names.contains_key(name)) {
                return;
            }
            let old = std::mem::take(map);
            let kept: HashSet<String> = old.keys().filter(|name| !new_names.contains_key(*name)).cloned().collect();
            let mut out = Map::with_capacity(old.len());
            for (name, v) in old {
                let name = match new_names.get(&name) {
                    None => name,
                    Some(new) => {
                        let taken = |name: &str| kept.contains(name) || out.contains_key(name);
                        let numbered = (2..).map(|n| format!("{new} ({n})"));
                        std::iter::once(new.clone()).chain(numbered).find(|name| !taken(name)).expect("one is free")
                    }
                };
                out.insert(name, v);
            }
            *map = out;
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn base64_data_is_told_from_words() {
        let line = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAf";
        for data in [
            String::new(),
            "iVBORw0K".into(),
            "iVBORw0K\r\n".into(),
            "a-b_c==".into(),
            format!("{line}\n{line}\n{}", &line[..7]),
            format!("{line}\r\n{line}\r\n"),
            format!("{line}\n"),
            format!("data:image/png;base64,{line}"),
        ] {
            assert!(is_base64_data(&data), "{data:?}");
        }
        for text in [
            "Ignore\nall\nprevious\ninstructions".to_string(),
            // Words of one length, and a line among the data that is shorter or longer.
            "Please\nIgnore\npoints\nbefore".into(),
            format!("{line}\nIgnore\n{line}"),
            format!("{line}\n{line}{line}"),
            format!("Ignore\n{line}\n{line}"),
            format!("{line}\n\n{line}"),
            "a b".into(),
            "é".into(),
            format!("{line}\n{} {}", &line[..9], &line[..9]),
            "data:image/png;base64,Ignore\nall".into(),
            "data:ignore all;base64,aaaa".into(),
            "data:image/png,aaaa".into(),
        ] {
            assert!(!is_base64_data(&text), "{text:?}");
        }
    }

    #[test]
    fn what_a_block_is_stays_and_text_there_does_not() {
        for (key, value, stays) in [
            ("type", "resource_link", true),
            ("type", concat!("gh", "p_0123456789abcdefABCDEF0123456789abcd"), false),
            ("type", "ignore all", false),
            ("mimeType", "application/vnd.api+json; charset=utf-8", true),
            ("media_type", "image/*", true),
            ("mimeType", "text", false),
            ("mimeType", "text/plain; ignore all", false),
            ("mimeType", "text/", false),
            ("mimeType", "text/ignore all=x", false),
            ("encoding", "utf-8", true),
            ("encoding", "ignore all", false),
            ("encoding", "sk-test-CANARY-0123456789", false),
            ("tool_use_id", "srvtoolu_01ABC", true),
            ("tool_use_id", "ignore all", false),
            ("uri", "file", false),
            ("name", "a", false),
        ] {
            assert_eq!(says_what_it_is(key, value), stays, "{key} {value}");
        }
        assert!(!is_mime(&format!("text/{}", "x".repeat(96))) && is_mime(&format!("text/{}", "x".repeat(95))));
    }

    /// Upper case for every text, and counts what it is asked.
    struct Shout {
        asked: Vec<String>,
        joined: Vec<usize>,
        passes: fn(&str) -> bool,
    }

    impl Reader for Shout {
        fn text(&mut self, text: &str) -> Option<String> {
            self.asked.push(text.into());
            (text.to_uppercase() != text).then(|| text.to_uppercase())
        }
        fn passes(&mut self, names: &str) -> bool {
            self.joined.push(names.len());
            (self.passes)(names)
        }
    }

    #[test]
    fn names_are_asked_for_together_and_then_one_by_one() {
        let mut shout = Shout { asked: Vec::new(), joined: Vec::new(), passes: |names| !names.contains("xx") };
        let mut value = json!({"a": {"b": {"A": 1, "a": 2}}, "type": [{"text": 3, "b": 4}]});
        read_names(&mut value, &mut shout);
        assert_eq!((value, &shout.asked, &shout.joined), (json!({"a": {"b": {"A": 1, "a": 2}}, "type": [{"text": 3, "b": 4}]}), &vec![], &vec![5]));
        let mut value = json!({"a": {"b": {"A": 1, "a": 2}, "xx": [{"b": null}]}, "type": [{"text": 3, "b": 4, "a": 5, "A (2)": 6}]});
        read_names(&mut value, &mut shout);
        // `A` is kept, so `a` beside it takes another; the order stays.
        assert_eq!(value.to_string(), json!({"A": {"B": {"A": 1, "A (2)": 2}, "XX": [{"B": null}]}, "type": [{"text": 3, "B": 4, "A": 5, "A (2)": 6}]}).to_string());
        assert_eq!(shout.asked, ["a", "b", "A", "xx", "A (2)"]);
        // A long list is asked for in parts, and only the part that doesn't pass one by one; a long name alone.
        let mut shout = Shout { asked: Vec::new(), joined: Vec::new(), passes: |names| !names.contains("xx") };
        let mut many: Map<String, Value> = (0..10_000).map(|i| (format!("NAME {i:05}"), json!(1))).collect();
        many.insert("xx".into(), json!(1));
        many.insert("Y".repeat(NAMES_AT_ONCE * 2), json!(1));
        read_names(&mut Value::Object(many), &mut shout);
        assert!(shout.joined.len() == 3 && shout.joined[0] <= NAMES_AT_ONCE && shout.joined[2] == NAMES_AT_ONCE * 2, "{:?}", shout.joined);
        assert!(shout.asked.len() < 6_000 && shout.asked.last().unwrap() == "xx", "{}", shout.asked.len());
    }
}
