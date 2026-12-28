//! Minimal Server-Sent Events reader (the gate's `/v1` stream): `event:` and `data:` fields,
//! blank-line dispatch, `:` comments ignored, multi-line `data` joined with `\n`.

use std::io::{self, BufRead};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event {
    pub name: String,
    pub data: String,
}

pub struct EventReader<R: BufRead> {
    inner: R,
}

impl<R: BufRead> EventReader<R> {
    pub fn new(inner: R) -> Self {
        EventReader { inner }
    }

    /// The next complete event, or `None` at end of stream. An event cut off
    /// before its terminating blank line is dropped, never half-delivered.
    pub fn next_event(&mut self) -> io::Result<Option<Event>> {
        let mut name = String::new();
        let mut data: Vec<String> = Vec::new();
        let mut line = String::new();
        loop {
            line.clear();
            if self.inner.read_line(&mut line)? == 0 {
                return Ok(None);
            }
            let l = line.trim_end_matches(['\n', '\r']);
            if l.is_empty() {
                if name.is_empty() && data.is_empty() {
                    continue;
                }
                let name = if name.is_empty() {
                    "message".to_string()
                } else {
                    name
                };
                return Ok(Some(Event {
                    name,
                    data: data.join("\n"),
                }));
            }
            if l.starts_with(':') {
                continue;
            }
            let (field, value) = match l.split_once(':') {
                Some((f, v)) => (f, v.strip_prefix(' ').unwrap_or(v)),
                None => (l, ""),
            };
            match field {
                "event" => name = value.to_string(),
                "data" => data.push(value.to_string()),
                _ => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn events(s: &str) -> Vec<Event> {
        let mut r = EventReader::new(s.as_bytes());
        let mut out = Vec::new();
        while let Some(e) = r.next_event().unwrap() {
            out.push(e);
        }
        out
    }

    #[test]
    fn parses_events_comments_and_multiline_data() {
        let got =
            events(": hi\nevent: signal\ndata: a\ndata: b\n\nevent: done\r\ndata: {}\r\n\r\n");
        assert_eq!(got.len(), 2);
        assert_eq!(
            got[0],
            Event {
                name: "signal".into(),
                data: "a\nb".into()
            }
        );
        assert_eq!(got[1].name, "done");
    }

    #[test]
    fn default_event_name_is_message_and_blank_runs_are_skipped() {
        let got = events("\n\ndata: x\n\n");
        assert_eq!(
            got,
            vec![Event {
                name: "message".into(),
                data: "x".into()
            }]
        );
    }

    #[test]
    fn unterminated_trailing_event_is_dropped() {
        assert!(events("event: verdict\ndata: {}").is_empty());
    }
}
