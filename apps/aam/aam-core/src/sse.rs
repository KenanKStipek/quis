//! A byte-level server-sent-events parser that tolerates frames split at any
//! byte boundary (including inside a UTF-8 sequence or a CRLF pair), and keeps
//! each event's raw bytes so untouched events pass through byte-identical.

/// One SSE event (the lines up to and including the blank line).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SseEvent {
    /// The original bytes, terminator included.
    pub raw: Vec<u8>,
    /// The `event:` field, if any.
    pub event: Option<String>,
    /// All `data:` lines joined with `\n`; `None` when there were none.
    pub data: Option<String>,
    /// Other lines (`id:`, `retry:`, comments), kept for re-serialization.
    pub other: Vec<String>,
}

impl SseEvent {
    /// A new event with an `event:` name (optional) and a data payload.
    pub fn new(event: Option<&str>, data: &str) -> Self {
        let mut ev = SseEvent {
            raw: Vec::new(),
            event: event.map(str::to_string),
            data: Some(data.to_string()),
            other: Vec::new(),
        };
        ev.raw = ev.serialize();
        ev
    }

    /// Replace the data payload and re-serialize.
    pub fn with_data(mut self, data: &str) -> Self {
        self.data = Some(data.to_string());
        self.raw = self.serialize();
        self
    }

    fn serialize(&self) -> Vec<u8> {
        let mut out = String::new();
        for line in &self.other {
            out.push_str(line);
            out.push('\n');
        }
        if let Some(ev) = &self.event {
            out.push_str("event: ");
            out.push_str(ev);
            out.push('\n');
        }
        if let Some(data) = &self.data {
            for line in data.split('\n') {
                out.push_str("data: ");
                out.push_str(line);
                out.push('\n');
            }
        }
        out.push('\n');
        out.into_bytes()
    }
}

/// Largest event (bytes buffered without a blank line) the parser accepts.
pub const MAX_EVENT_BYTES: usize = 16 * 1024 * 1024;

#[derive(Default)]
pub struct SseParser {
    buf: Vec<u8>,
    /// Set once an event outgrew [`MAX_EVENT_BYTES`]; the parser then accepts
    /// nothing more.
    overflowed: bool,
    /// Start of the event currently being accumulated, within `buf`.
    scanned: usize,
    event: Option<String>,
    data: Option<String>,
    other: Vec<String>,
}

impl SseParser {
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether an event outgrew [`MAX_EVENT_BYTES`] (the stream is then
    /// refused, not forwarded unparsed).
    pub fn overflowed(&self) -> bool {
        self.overflowed
    }

    /// Feed bytes; returns every event completed by them.
    pub fn push(&mut self, bytes: &[u8]) -> Vec<SseEvent> {
        if self.overflowed {
            return Vec::new();
        }
        self.buf.extend_from_slice(bytes);
        let mut events = Vec::new();
        let mut event_start = 0;
        while let Some((line_end, next)) = find_line(&self.buf, self.scanned) {
            let line = &self.buf[self.scanned..line_end];
            if line.is_empty() {
                events.push(SseEvent {
                    raw: self.buf[event_start..next].to_vec(),
                    event: self.event.take(),
                    data: self.data.take(),
                    other: std::mem::take(&mut self.other),
                });
                event_start = next;
            } else {
                let line = String::from_utf8_lossy(line).into_owned();
                self.field(line);
            }
            self.scanned = next;
        }
        self.buf.drain(..event_start);
        self.scanned -= event_start;
        if self.buf.len() > MAX_EVENT_BYTES {
            self.overflowed = true;
            self.buf = Vec::new();
            self.scanned = 0;
        }
        events
    }

    /// End of stream: an unterminated trailing event is returned raw.
    pub fn finish(&mut self) -> Option<SseEvent> {
        if self.buf.is_empty() || self.overflowed {
            return None;
        }
        // Parse any last unterminated line, then hand everything back as-is.
        if self.scanned < self.buf.len() {
            let mut end = self.buf.len();
            while end > self.scanned && matches!(self.buf[end - 1], b'\r' | b'\n') {
                end -= 1;
            }
            let line = String::from_utf8_lossy(&self.buf[self.scanned..end]).into_owned();
            if !line.is_empty() {
                self.field(line);
            }
        }
        let raw = std::mem::take(&mut self.buf);
        self.scanned = 0;
        Some(SseEvent {
            raw,
            event: self.event.take(),
            data: self.data.take(),
            other: std::mem::take(&mut self.other),
        })
    }

    fn field(&mut self, line: String) {
        let (name, value) = match line.find(':') {
            Some(0) => {
                self.other.push(line);
                return;
            }
            Some(i) => {
                let v = &line[i + 1..];
                (&line[..i], v.strip_prefix(' ').unwrap_or(v))
            }
            None => (line.as_str(), ""),
        };
        match name {
            "event" => self.event = Some(value.to_string()),
            "data" => match &mut self.data {
                Some(d) => {
                    d.push('\n');
                    d.push_str(value);
                }
                None => self.data = Some(value.to_string()),
            },
            _ => self.other.push(line.clone()),
        }
    }
}

/// The next complete line starting at `from`: (end of content, start of next
/// line). A trailing lone `\r` is not complete — a `\n` may follow.
fn find_line(buf: &[u8], from: usize) -> Option<(usize, usize)> {
    let mut i = from;
    while i < buf.len() {
        match buf[i] {
            b'\n' => return Some((i, i + 1)),
            b'\r' => {
                return match buf.get(i + 1) {
                    Some(b'\n') => Some((i, i + 2)),
                    Some(_) => Some((i, i + 1)),
                    None => None,
                }
            }
            _ => i += 1,
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    const STREAM: &str = "event: a\ndata: {\"x\":\"é\"}\n\n: comment\r\ndata: one\r\ndata: two\r\n\r\ndata: [DONE]\n\n";

    fn parse_split(bytes: &[u8], cuts: &[usize]) -> Vec<SseEvent> {
        let mut p = SseParser::new();
        let mut out = Vec::new();
        let mut last = 0;
        for &c in cuts {
            out.extend(p.push(&bytes[last..c]));
            last = c;
        }
        out.extend(p.push(&bytes[last..]));
        out.extend(p.finish());
        out
    }

    #[test]
    fn parses_events_and_keeps_raw_bytes() {
        let events = parse_split(STREAM.as_bytes(), &[]);
        assert_eq!(events.len(), 3);
        assert_eq!(events[0].event.as_deref(), Some("a"));
        assert_eq!(events[0].data.as_deref(), Some("{\"x\":\"é\"}"));
        assert_eq!(events[1].data.as_deref(), Some("one\ntwo"));
        assert_eq!(events[1].other, vec![": comment".to_string()]);
        assert_eq!(events[2].data.as_deref(), Some("[DONE]"));
        let raw: Vec<u8> = events.iter().flat_map(|e| e.raw.clone()).collect();
        assert_eq!(raw, STREAM.as_bytes());
    }

    #[test]
    fn every_two_and_three_way_byte_split_parses_identically() {
        let bytes = STREAM.as_bytes();
        let whole = parse_split(bytes, &[]);
        for i in 1..bytes.len() {
            assert_eq!(parse_split(bytes, &[i]), whole, "split at {i}");
            for j in i + 1..bytes.len() {
                assert_eq!(parse_split(bytes, &[i, j]), whole, "split at {i},{j}");
            }
        }
    }

    #[test]
    fn an_oversized_event_overflows_instead_of_buffering_forever() {
        let mut p = SseParser::new();
        assert!(p.push(b"data: ok\n\n").len() == 1);
        let chunk = vec![b'x'; 1024 * 1024];
        assert!(p.push(b"data: ").is_empty());
        // "data: " plus 15 MiB fits under the 16 MiB cap; one more MiB does not.
        for _ in 0..15 {
            assert!(p.push(&chunk).is_empty());
            assert!(!p.overflowed());
        }
        assert!(p.push(&chunk).is_empty());
        assert!(p.overflowed());
        assert!(p.push(b"\n\ndata: late\n\n").is_empty(), "nothing after an overflow");
        assert!(p.finish().is_none());
    }

    #[test]
    fn unterminated_tail_is_returned_raw() {
        let mut p = SseParser::new();
        assert!(p.push(b"data: partial").is_empty());
        let tail = p.finish().unwrap();
        assert_eq!(tail.raw, b"data: partial");
        assert_eq!(tail.data.as_deref(), Some("partial"));
    }
}
