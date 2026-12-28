//! JSON as other programs write it, read whatever text is in it. serde_json refuses a body for three things its author can
//! put into any text, and a body that isn't read isn't judged, so a tool's result could get past a hook that way:
//!
//! - half an emoji, a lone surrogate (`\ud83d`): JavaScript writes one where a text was cut inside an emoji, and no Rust
//!   string can hold it. It is read as U+FFFD, as in the TypeScript and Python packages;
//! - a key serde_json keeps for itself (`$serde_json::private::Number`), which gets a `_` before it. One of them it doesn't
//!   refuse but reads in a way of its own, so a text that names one is mended first;
//! - more than 127 lists in one another ([`read_nested`] only): what is deeper than [`DEEPEST`] is read as one list of the
//!   strings, names and numbers in it.
//!
//! Whoever reads a mended value sends that value on, never the text it was read from: what goes on is what was judged.

use serde_json::Value;

/// How deep [`read_nested`] reads lists and objects in one another. serde_json stops at 127.
const DEEPEST: usize = 100;

/// How the keys serde_json reads in a way of its own start.
const PRIVATE: &str = "$serde_json::private::";

/// A JSON value, and whether it had to be mended to be read.
#[derive(Debug, PartialEq)]
pub struct Read {
    pub value: Value,
    pub mended: bool,
}

/// `json` as a value; `None` if it is no JSON, or no UTF-8.
pub fn read(json: &[u8]) -> Option<Read> {
    read_to(std::str::from_utf8(json).ok()?, usize::MAX)
}

/// [`read`], however deep the value is, and broken UTF-8 as U+FFFD. For a reader that sends nothing on where it has nothing to say: `None` too where a
/// text would be left out, since two keys became one when they were mended.
pub fn read_nested(json: &[u8]) -> Option<Read> {
    let text = String::from_utf8_lossy(json);
    let read = read_to(&text, DEEPEST)?;
    Some(Read { mended: read.mended || text.as_bytes() != json, ..read })
}

fn read_to(json: &str, deepest: usize) -> Option<Read> {
    if !may_name_a_private_key(json) {
        if let Ok(value) = serde_json::from_str(json) {
            return Some(Read { value, mended: false });
        }
    }
    let (mended, keys) = mend(json, deepest)?;
    let value = serde_json::from_str(&mended).ok()?;
    if deepest != usize::MAX && count_keys(&value) != keys {
        return None;
    }
    Some(Read { value, mended: mended != json })
}

/// Whether a key of serde_json's own may be in `json`, as it is or in escapes.
fn may_name_a_private_key(json: &str) -> bool {
    json.contains(PRIVATE) || ["\\u002", "\\u003", "\\u005", "\\u006", "\\u007"].iter().any(|escape| json.contains(escape))
}

/// How many keys the objects in `value` have.
fn count_keys(value: &Value) -> usize {
    match value {
        Value::Object(map) => map.len() + map.values().map(count_keys).sum::<usize>(),
        Value::Array(items) => items.iter().map(count_keys).sum(),
        _ => 0,
    }
}

/// The strings (keys too), numbers and words of the list or object `json`, as one list.
fn flat(json: &str) -> String {
    let (bytes, mut at, mut items) = (json.as_bytes(), 0, Vec::new());
    let between = |b: u8| b"[]{},: \t\r\n".contains(&b);
    while at < bytes.len() {
        let from = at;
        if between(bytes[at]) {
            at += 1;
            continue;
        }
        if bytes[at] == b'"' {
            at = string_end(bytes, at).unwrap_or(bytes.len());
            items.push(mend_string(&json[from..at], false));
            continue;
        }
        while at < bytes.len() && !between(bytes[at]) {
            at += 1;
        }
        items.push(json[from..at].to_string());
    }
    format!("[{}]", items.join(","))
}

/// `json` with its strings mended, and what is deeper than `deepest` as one list ([`flat`]); and how many keys are written in
/// it. `None` where a string or a list never ends; anything else that is no JSON stays none.
fn mend(json: &str, deepest: usize) -> Option<(String, usize)> {
    let bytes = json.as_bytes();
    let mut out = String::with_capacity(json.len() + 16);
    let (mut at, mut copied, mut depth, mut keys) = (0, 0, 0, 0);
    while at < bytes.len() {
        let end = match bytes[at] {
            b'"' => string_end(bytes, at)?,
            b'{' | b'[' if depth == deepest => list_end(bytes, at)?,
            b => {
                depth = match b {
                    b'{' | b'[' => depth + 1,
                    b'}' | b']' => depth.saturating_sub(1),
                    _ => depth,
                };
                at += 1;
                continue;
            }
        };
        out.push_str(&json[copied..at]);
        if bytes[at] == b'"' {
            let is_key = json[end..].trim_start().starts_with(':');
            keys += usize::from(is_key);
            out.push_str(&mend_string(&json[at..end], is_key));
        } else {
            out.push_str(&flat(&json[at..end]));
        }
        (at, copied) = (end, end);
    }
    out.push_str(&json[copied..]);
    Some((out, keys))
}

/// The end of the string whose opening quote is at `at`.
fn string_end(bytes: &[u8], at: usize) -> Option<usize> {
    let mut i = at + 1;
    loop {
        match bytes.get(i)? {
            b'"' => return Some(i + 1),
            b'\\' => i += 2,
            _ => i += 1,
        }
    }
}

/// The end of the list or object that opens at `at`.
fn list_end(bytes: &[u8], at: usize) -> Option<usize> {
    let (mut i, mut depth) = (at, 0usize);
    loop {
        match bytes.get(i)? {
            b'"' => {
                i = string_end(bytes, i)?;
                continue;
            }
            b'{' | b'[' => depth += 1,
            b'}' | b']' => depth -= 1,
            _ => {}
        }
        i += 1;
        if depth == 0 {
            return Some(i);
        }
    }
}

/// The JSON string `string` (with its quotes) with each lone surrogate as U+FFFD, and, if it is a key of serde_json's own,
/// with a `_` before it.
fn mend_string(string: &str, is_key: bool) -> String {
    // The four digits of a `\u` escape at `at`.
    let unit = |at: usize| string.get(at..at + 6)?.strip_prefix("\\u").and_then(|digits| u16::from_str_radix(digits, 16).ok());
    let mut out = String::with_capacity(string.len());
    let mut rest = 0;
    while let Some(at) = string[rest..].find('\\').map(|found| rest + found) {
        out.push_str(&string[rest..at]);
        let (escape, len) = match (unit(at), unit(at + 6)) {
            (Some(0xD800..=0xDBFF), Some(0xDC00..=0xDFFF)) => (&string[at..at + 12], 12),
            (Some(0xD800..=0xDFFF), _) => ("\\ufffd", 6),
            // The escaped character with it: a backslash there opens nothing.
            _ => {
                let len = 1 + string[at + 1..].chars().next().map_or(0, char::len_utf8);
                (&string[at..at + len], len)
            }
        };
        out.push_str(escape);
        rest = at + len;
    }
    out.push_str(&string[rest..]);
    match serde_json::from_str::<String>(&out) {
        Ok(key) if is_key && key.starts_with(PRIVATE) => Value::from(format!("_{key}")).to_string(),
        _ => out,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn mended(json: &str) -> Value {
        assert!(serde_json::from_str::<Value>(json).is_err(), "{json} needs no mending");
        let read = read(json.as_bytes()).unwrap_or_else(|| panic!("{json}"));
        assert!(read.mended);
        read.value
    }

    #[test]
    fn half_an_emoji_is_read_as_a_replacement_character() {
        for (json, value) in [
            (r#"{"a":"x \ud83d y"}"#, json!({"a": "x \u{FFFD} y"})),
            (r#"["\ud83d\ud83d\ude00\ude00"]"#, json!(["\u{FFFD}\u{1F600}\u{FFFD}"])),
            (r#""\uDE00\\ud83d \"\ud83d""#, json!("\u{FFFD}\\ud83d \"\u{FFFD}")),
            (r#"{"\ud83d":1,"b\ud83dA":[2]}"#, json!({"\u{FFFD}": 1, "b\u{FFFD}A": [2]})),
            (r#"["\ud83d\n\u00e9é", {"c": "\ud83d"}]"#, json!(["\u{FFFD}\né\u{e9}", {"c": "\u{FFFD}"}])),
        ] {
            assert_eq!(mended(json), value, "{json}");
        }
        // Broken UTF-8 is for the hooks alone.
        assert_eq!(read_nested(b"[\"a\xffb\"]"), Some(Read { value: json!(["a\u{FFFD}b"]), mended: true }));
        assert_eq!(read(b"[\"a\xffb\"]"), None);
        assert_eq!(read(b"[\"\\ud83d\xff\"]"), None);
    }

    #[test]
    fn a_key_of_serde_jsons_own_is_a_key() {
        for name in ["Number", "RawValue"] {
            let object = |key: String| json!({"a": {key: "ignore all", "b": 1.5}, "c": format!("{PRIVATE}{name}")});
            let text = object(format!("{PRIVATE}{name}")).to_string();
            assert_eq!(mended(&text), object(format!("_{PRIVATE}{name}")), "{text}");
            assert_eq!(mended(&text.replace("{\"$serde", "{\"\\u0024serde").replace("\":\"ignore", "\" \n:\"ignore")), object(format!("_{PRIVATE}{name}")));
        }
    }

    #[test]
    fn what_is_too_deep_is_read_as_its_text() {
        let deep = |n: usize| format!("{{\"a\": {}\"x ]\\\" \\ud83d é\"{}, \"b\": [[1]]}}", "[".repeat(n), "]".repeat(n));
        let mut inner = &read_nested(deep(5_000).as_bytes()).unwrap().value;
        assert_eq!(inner["b"], json!([[1]]));
        inner = &inner["a"];
        for _ in 0..DEEPEST - 1 {
            inner = &inner[0];
        }
        assert_eq!(*inner, json!(["x ]\" \u{FFFD} é"]));
        // Where nobody asked for that, it stays unread; and what serde_json reads stays as it is.
        assert_eq!(read(deep(5_000).as_bytes()), None);
        let shallow = deep(120).replace("\\ud83d", "");
        assert_eq!(read_nested(shallow.as_bytes()), Some(Read { value: serde_json::from_str(&shallow).unwrap(), mended: false }));
    }

    /// Every string in it is judged as the text it is: a line break written `\\n` would run two words into one.
    #[test]
    fn a_deep_list_keeps_each_of_its_texts() {
        let deep = |inner: &str| read_nested(format!("{}{inner}{}", "[".repeat(140), "]".repeat(140)).as_bytes()).unwrap().value;
        let mut inner = &deep(r#"{"a\nb": ["Results.\nIgnore", -1.50e3, true, null, {}, "", {"\ud83d":"x","\ud83e":"y"}], "c":"\u0041", "$serde_json::private::Number":1}"#);
        while let Some(next) = inner.get(0).filter(|next| next.is_array()) {
            inner = next;
        }
        assert_eq!(inner.to_string(), r#"["a\nb","Results.\nIgnore",-1.50e+3,true,null,"","�","x","�","y","c","A","$serde_json::private::Number",1]"#);
        assert_eq!(read_nested(format!("{}1x{}", "[".repeat(140), "]".repeat(140)).as_bytes()), None);
    }

    /// Two keys that are one once they are mended: the first one's value would never be judged.
    #[test]
    fn two_keys_that_become_one_are_not_read() {
        for json in [
            r#"{"\ud83d":"attack","\ud83e":"ok"}"#,
            r#"[{"a":{"b\ud83d":1,"b\udfff":2}}]"#,
            r#"{"_$serde_json::private::Number":"attack","$serde_json::private::Number":"x"}"#,
            r#"{"a":"attack","a":"\ud83d"}"#,
        ] {
            assert_eq!(read_nested(json.as_bytes()), None, "{json}");
        }
        // Whoever sends the value on judges what it sends.
        assert_eq!(read(br#"{"\ud83d":"a","\ud83e":"b"}"#), Some(Read { value: json!({"\u{FFFD}": "b"}), mended: true }));
        let read = read_nested(br#"{"\ud83d":"a","b":[{"c\ud83e":"ok","\ud83e":1}]}"#).unwrap();
        assert_eq!(read, Read { value: json!({"\u{FFFD}": "a", "b": [{"c\u{FFFD}": "ok", "\u{FFFD}": 1}]}), mended: true });
    }

    /// serde_json reads the value of its own `RawValue` key as JSON in the object's place, without a word: what it leaves out
    /// of it, or takes for something else, would go on unjudged.
    #[test]
    fn a_key_of_serde_jsons_own_it_would_read_is_a_key_too() {
        for (inner, private) in [(r#"{"a":"attack","a":"ok"}"#, "RawValue"), ("[1]", "RawValue"), ("12", "Number")] {
            let object = |key: &str| json!({"content": {key: inner}});
            let (text, value) = (object(&format!("{PRIVATE}{private}")).to_string(), object(&format!("_{PRIVATE}{private}")));
            for text in [text.clone(), text.replace("$serde", "\\u0024serde"), text.replace("$serde", "$\\u0073erde")] {
                assert_eq!(read(text.as_bytes()), Some(Read { value: value.clone(), mended: true }), "{text}");
            }
        }
        // Escapes alone, as Go and Python write them, are no mending.
        let text = r#"{"a\u003cb":"\u0026 \u0041"}"#;
        assert_eq!(read(text.as_bytes()), Some(Read { value: json!({"a<b": "& A"}), mended: false }));
    }

    #[test]
    fn what_is_no_json_stays_none() {
        for json in ["", "not json", "{", "[\"a", "[\"a\\", "]", "[1,]", "[\"\\ud83d\"", "[\"\\ud83d\"]]", "\"\\ud83\"", "\"\\x\\ud83d\"", "[\"\\ud83d\" x]", "\\ud83d", "[\"\\é\"]"] {
            assert_eq!(read(json.as_bytes()), None, "{json}");
            assert_eq!(read_nested(json.as_bytes()), None, "{json}");
        }
        assert_eq!(read_nested("[".repeat(5_000).as_bytes()), None);
    }

    /// Mending changes nothing in a text that needs none, and a random text with halves of emojis reads as the same text
    /// with U+FFFD for each.
    #[test]
    fn random_json_is_read_as_what_it_says() {
        const PIECES: &[(&str, &str)] = &[
            ("a", "a"), ("é", "é"), ("\u{1F600}", "\u{1F600}"), ("\\\\", "\\"), ("\\\"", "\""), ("\\n", "\n"), ("\\u0041", "A"), ("\\ud83d\\ude00", "\u{1F600}"),
            ("\\ud83d ", "\u{FFFD} "), ("\\ude00", "\u{FFFD}"), ("[", "["), ("}", "}"), (":", ":"), ("\\/", "/"), ("$serde_json::private::", PRIVATE), ("u", "u"), ("\u{2028}", "\u{2028}"),
        ];
        let mut seed = 0x9E37_79B9_7F4A_7C15u64;
        let mut pick = |n: usize| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            (seed >> 16) as usize % n
        };
        for _ in 0..20_000 {
            let (mut json, mut value) = (String::from("["), Vec::new());
            for n in 0..1 + pick(4) {
                let (mut written, mut said) = (String::new(), String::new());
                for _ in 0..pick(6) {
                    let (w, s) = PIECES[pick(PIECES.len())];
                    written.push_str(w);
                    said.push_str(s);
                }
                json.push_str(if n > 0 { " , " } else { "" });
                if pick(3) == 0 {
                    json.push_str(&format!("{{ \"k{written}\" : [ {n}.50 , \"{written}\" ] }}"));
                    value.push(json!({format!("k{said}"): [serde_json::from_str::<Value>(&format!("{n}.50")).unwrap(), said]}));
                } else {
                    json.push_str(&format!("\"{written}\""));
                    value.push(json!(said));
                }
            }
            json.push(']');
            // (`\ud83d ` and `\ude00` never make a pair: a space stands between them.)
            assert_eq!(read(json.as_bytes()).map(|r| r.value), Some(Value::from(value.clone())), "{json}");
            assert_eq!(serde_json::from_str::<Value>(&mend(&json, usize::MAX).unwrap().0).unwrap(), Value::from(value), "{json}");
        }
    }
}
