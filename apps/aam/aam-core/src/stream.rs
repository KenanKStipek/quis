//! Chunk-boundary-safe restore (docs/aam-plugin.md §4.5). For every chunking of
//! an input, the concatenation of `push(chunk)` outputs plus `finish()` equals
//! the non-streaming `scan_replace` of the whole input.
//!
//! Text is held back only while a placeholder could still be forming at the end
//! of the buffer, or a complete one still needs the next character to confirm
//! its right boundary.

use std::sync::Arc;

use gate_core::{begins_word, EMPHASIS_MARKS, ESCAPE_REACH};

use crate::scan::{is_word, Dict};

/// How much of the text gone on already is kept, in characters: all that decides whether a word begins behind it
/// ([`gate_core::begins_word`]).
const KEPT: usize = ESCAPE_REACH + EMPHASIS_MARKS + 1;

pub struct StreamRestorer {
    dict: Arc<Dict>,
    /// The raw text: the end of what has gone on, then what is held back.
    text: String,
    /// Where what is held back starts in `text`.
    from: usize,
}

impl StreamRestorer {
    pub fn new(dict: Arc<Dict>) -> Self {
        StreamRestorer {
            dict,
            text: String::new(),
            from: 0,
        }
    }

    pub fn push(&mut self, chunk: &str) -> String {
        if self.dict.is_empty() {
            return chunk.to_string();
        }
        self.text.push_str(chunk);
        let cut = self.cut();
        self.drain(cut, false)
    }

    pub fn finish(&mut self) -> String {
        self.drain(self.text.len(), true)
    }

    /// Where in `text` it must be held back from.
    fn cut(&self) -> usize {
        let text = &self.text;
        // A tail longer than every key and the emphasis behind it can neither be a key's proper prefix nor
        // a key whose end isn't known yet, so only the last bytes need checking.
        let mut start = text.len().saturating_sub(self.dict.max_key_bytes() + EMPHASIS_MARKS).max(self.from);
        while !text.is_char_boundary(start) {
            start += 1;
        }
        for (off, first) in text[start..].char_indices() {
            let at = start + off;
            let tail = &text[at..];
            let undecided = |key: &str| {
                let behind = tail.strip_prefix(key);
                // §4.2: a word ends before one to three `_` that nothing of a word stands behind.
                let marks = behind.is_some_and(|rest| rest.is_empty() || key.ends_with(is_word) && rest.len() <= EMPHASIS_MARKS && rest.bytes().all(|b| b == b'_'));
                marks || (tail.len() < key.len() && key.starts_with(tail))
            };
            if self.dict.keys_starting_with(first).any(undecided) && (!is_word(first) || begins_word(text, at)) {
                return at;
            }
        }
        text.len()
    }

    fn drain(&mut self, limit: usize, final_: bool) -> String {
        let mut out = String::new();
        let mut pos = self.from;
        while pos < limit {
            match self.dict.match_at(&self.text, pos, final_) {
                Some(i) => {
                    let (key, value) = self.dict.entry(i);
                    out.push_str(value);
                    pos += key.len();
                }
                None => {
                    let c = self.text[pos..].chars().next().expect("pos < limit <= len");
                    out.push(c);
                    pos += c.len_utf8();
                }
            }
        }
        // What went on long ago is dropped once there is much of it, so each byte is moved once.
        let kept = self.text[..pos].char_indices().rev().nth(KEPT - 1).map_or(0, |(at, _)| at);
        self.from = pos;
        if kept > self.text.len() - kept {
            self.text.drain(..kept);
            self.from -= kept;
        }
        out
    }
}
