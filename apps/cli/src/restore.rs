//! `quis restore` — put the originals back into text that came back from a
//! model (`docs/aam-plugin.md` §4.2 and §4.5).
//!
//! The scan is the shared one (`conformance/aam/reference.py`), from `aam-core`:
//! a single left-to-right pass over Unicode scalar values, longest key first
//! (ties in plain string order), replacement is simultaneous so output is never
//! re-scanned, and keys that start or end with a word character (`_` or a letter
//! or digit of a script written with spaces, accented ones included) must not
//! touch another word character in the raw input. Input
//! is restored as it streams, through `aam-core`'s chunk-safe `StreamRestorer`,
//! so `restore` works on a pipe without waiting for its end.
//!
//! The map is radioactive (`docs/aam-plugin.md` §6): it is read, used and dropped. Nothing here
//! logs it, and error messages never quote its contents.

use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::path::Path;
use std::sync::Arc;

use aam_core::{Dict, StreamRestorer};

use crate::exit::CliError;

/// `restore_text(text, reverse_map)` from the reference implementation.
pub fn restore_text(text: &str, reverse_map: &BTreeMap<String, String>) -> String {
    Dict::new(reverse_map.clone()).scan_replace(text)
}

/// Why [`restore_stream`] stopped early.
#[derive(Debug)]
pub enum StreamError {
    /// The input could not be read, or is not UTF-8 text.
    Read(io::ErrorKind),
    /// The output was closed or could not be written.
    Write,
}

/// Restore `input` into `output` chunk by chunk: each chunk is written as soon
/// as no placeholder can still be forming at its end. UTF-8 sequences split
/// across reads are carried over; input that is not UTF-8 stops the run with
/// [`StreamError::Read`] (`InvalidData`) after what was already restored.
pub fn restore_stream(
    input: &mut dyn Read,
    output: &mut dyn Write,
    reverse_map: &BTreeMap<String, String>,
) -> Result<(), StreamError> {
    let mut restorer = StreamRestorer::new(Arc::new(Dict::new(reverse_map.clone())));
    let mut buf = vec![0u8; 16 * 1024];
    let mut carry: Vec<u8> = Vec::new();
    let write = |output: &mut dyn Write, text: &str| {
        output
            .write_all(text.as_bytes())
            .and_then(|_| output.flush())
            .map_err(|_| StreamError::Write)
    };
    loop {
        let n = match input.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(StreamError::Read(e.kind())),
        };
        carry.extend_from_slice(&buf[..n]);
        let valid = match std::str::from_utf8(&carry) {
            Ok(_) => carry.len(),
            // An incomplete sequence at the end: wait for the next read.
            Err(e) if e.error_len().is_none() => e.valid_up_to(),
            Err(_) => return Err(StreamError::Read(io::ErrorKind::InvalidData)),
        };
        let text = std::str::from_utf8(&carry[..valid]).expect("validated above");
        let out = restorer.push(text);
        carry.drain(..valid);
        write(output, &out)?;
    }
    if !carry.is_empty() {
        return Err(StreamError::Read(io::ErrorKind::InvalidData));
    }
    write(output, &restorer.finish())
}

/// Parse a map file: a JSON object of placeholder → original, or a whole
/// raw API verdict (the map is read from its `obfuscation_map`).
///
/// `judge --emit-map` writes one line per verdict. Restore takes the map of one
/// prompt, so a file of several lines must hold at most one that has entries
/// (`{}` lines — prompts nothing was obfuscated in — are skipped); placeholders
/// such as `SECRET_1` repeat across prompts with different originals, so maps
/// are never merged. Error messages never include file content.
pub fn parse_map(text: &str) -> Result<BTreeMap<String, String>, CliError> {
    let bad = |why: &str| CliError::Usage(format!("that isn't a file that judge --emit-map wrote: {why}"));
    if let Ok(value) = serde_json::from_str::<serde_json::Value>(text) {
        return map_from_value(&value);
    }
    let lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
    if lines.len() < 2 {
        return Err(bad("it isn't valid JSON"));
    }
    let mut maps = Vec::new();
    for (i, line) in lines.iter().enumerate() {
        let value: serde_json::Value = serde_json::from_str(line)
            .map_err(|_| bad(&format!("line {} isn't valid JSON", i + 1)))?;
        let map = map_from_value(&value)?;
        if !map.is_empty() {
            maps.push(map);
        }
    }
    match maps.len() {
        0 => Ok(BTreeMap::new()),
        1 => Ok(maps.remove(0)),
        n => Err(CliError::Usage(format!(
            "the file holds the real values of {n} texts, one a line, and restore takes those of one: \
             split the file"
        ))),
    }
}

fn map_from_value(value: &serde_json::Value) -> Result<BTreeMap<String, String>, CliError> {
    let bad = |why: &str| CliError::Usage(format!("that isn't a file that judge --emit-map wrote: {why}"));
    let obj = value
        .as_object()
        .ok_or_else(|| bad("it isn't a JSON object"))?;
    let obj = match obj.get("obfuscation_map") {
        Some(inner) => inner
            .as_object()
            .ok_or_else(|| bad("obfuscation_map is not an object"))?,
        None => obj,
    };
    obj.iter()
        .map(|(k, v)| match v.as_str() {
            Some(original) => Ok((k.clone(), original.to_string())),
            None => Err(bad("each value has to be a string")),
        })
        .collect()
}

/// Where the map comes from.
pub enum MapSource<'a> {
    Path(&'a Path),
    Fd(i32),
}

/// Read and parse a map, warning on stderr whenever it came off disk.
pub fn load_map(
    source: MapSource<'_>,
    warn: &mut dyn FnMut(&str),
) -> Result<BTreeMap<String, String>, CliError> {
    let mut text = String::new();
    match source {
        MapSource::Path(path) => {
            let mut file = std::fs::File::open(path).map_err(|e| {
                CliError::Usage(format!("can't open {}: {}", path.display(), e.kind()))
            })?;
            // A pipe such as /dev/fd/N is the intended carrier; only a regular
            // file is a map on disk.
            if crate::fd::is_on_disk(&file) {
                warn(&format!(
                    "warning: {} holds the real values. Delete it when you are done.",
                    path.display()
                ));
            }
            file.read_to_string(&mut text)
                .map_err(|_| CliError::Usage(format!("can't read {} as text", path.display())))?;
        }
        MapSource::Fd(fd) => {
            let mut file = crate::fd::dup(fd)?;
            // A pipe is the intended carrier; a regular file is a map on disk.
            if crate::fd::is_on_disk(&file) {
                warn(&format!(
                    "warning: file descriptor {fd} is a file on the disk. It holds the real values: \
                     delete it when you are done."
                ));
            }
            file.read_to_string(&mut text).map_err(|_| {
                CliError::Usage(format!("can't read file descriptor {fd} as text"))
            })?;
        }
    }
    parse_map(&text)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn map(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn restores_longest_first_with_word_boundaries() {
        let m = map(&[("SECRET_1", "one"), ("SECRET_10", "ten")]);
        assert_eq!(
            restore_text("SECRET_10 SECRET_1 XSECRET_1 SECRET_1A", &m),
            "ten one XSECRET_1 SECRET_1A"
        );
    }

    #[test]
    fn output_is_never_rescanned() {
        let m = map(&[("SECRET_1", "SECRET_2"), ("SECRET_2", "z")]);
        assert_eq!(restore_text("SECRET_1 SECRET_2", &m), "SECRET_2 z");
    }

    /// Hands out its input `step` bytes per read, as a slow pipe would.
    struct Trickle<'a> {
        data: &'a [u8],
        step: usize,
    }

    impl Read for Trickle<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let n = self.step.min(buf.len()).min(self.data.len());
            buf[..n].copy_from_slice(&self.data[..n]);
            self.data = &self.data[n..];
            Ok(n)
        }
    }

    #[test]
    fn streaming_matches_the_whole_text_restore_under_any_read_size() {
        let m = map(&[
            ("SECRET_1", "één"),
            ("SECRET_10", "ten"),
            ("EMAIL_1", "a@b"),
        ]);
        let text = "é SECRET_10, SECRET_1 and EMAIL_1; XSECRET_1 stays — SECRET_1";
        for step in 1..=text.len() {
            let mut out = Vec::new();
            let mut input = Trickle {
                data: text.as_bytes(),
                step,
            };
            restore_stream(&mut input, &mut out, &m).unwrap();
            assert_eq!(
                String::from_utf8(out).unwrap(),
                restore_text(text, &m),
                "step {step}"
            );
        }
    }

    #[test]
    fn streaming_writes_restored_text_before_the_input_ends() {
        // A pipe that has delivered a whole line but is not closed yet: the line
        // is written at once, only a possible placeholder prefix is held back.
        let m = map(&[("SECRET_1", "x")]);
        let mut restorer = StreamRestorer::new(Arc::new(Dict::new(m)));
        assert_eq!(
            restorer.push("key=SECRET_1 and more\nSEC"),
            "key=x and more\n"
        );
        assert_eq!(restorer.finish(), "SEC");
    }

    #[test]
    fn streaming_refuses_text_that_is_not_utf8() {
        let m = map(&[("SECRET_1", "x")]);
        let mut out = Vec::new();
        let err = restore_stream(&mut &b"ok \xff\xfe"[..], &mut out, &m).unwrap_err();
        assert!(matches!(err, StreamError::Read(io::ErrorKind::InvalidData)));
        // A sequence cut off by the end of the input is not text either.
        let err = restore_stream(&mut &b"ok \xc3"[..], &mut Vec::new(), &m).unwrap_err();
        assert!(matches!(err, StreamError::Read(io::ErrorKind::InvalidData)));
    }

    #[test]
    fn streaming_reports_a_closed_output() {
        struct Closed;
        impl Write for Closed {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                Err(io::ErrorKind::BrokenPipe.into())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let err = restore_stream(
            &mut &b"SECRET_1"[..],
            &mut Closed,
            &map(&[("SECRET_1", "x")]),
        )
        .unwrap_err();
        assert!(matches!(err, StreamError::Write));
    }

    #[test]
    fn map_file_may_be_a_bare_map_or_a_full_verdict() {
        let bare = parse_map("{\"SECRET_1\":\"x\"}").unwrap();
        let verdict =
            parse_map("{\"action\":\"obfuscate\",\"obfuscation_map\":{\"SECRET_1\":\"x\"}}")
                .unwrap();
        assert_eq!(bare, verdict);
    }

    #[test]
    fn an_emit_map_file_with_one_real_map_among_empty_ones_restores() {
        let m = parse_map("{}\n{\"SECRET_1\":\"x\"}\n{}\n").unwrap();
        assert_eq!(m, map(&[("SECRET_1", "x")]));
        assert!(parse_map("{}\n{}\n").unwrap().is_empty());
    }

    #[test]
    fn maps_for_several_prompts_are_refused_never_merged() {
        let err =
            parse_map("{\"SECRET_1\":\"sk-test-CANARY-a\"}\n{\"SECRET_1\":\"b\"}\n").unwrap_err();
        assert_eq!(err.code(), crate::exit::USAGE);
        assert!(err.message().contains("2 texts"), "{}", err.message());
        assert!(!err.message().contains("CANARY"));
        let err = parse_map("{}\nnope sk-test-CANARY\n").unwrap_err();
        assert!(err.message().contains("line 2") && !err.message().contains("CANARY"));
    }

    #[test]
    fn bad_maps_are_usage_errors_that_do_not_quote_content() {
        for text in [
            "nope sk-test-CANARY",
            "[1]",
            "{\"A_1\": 3}",
            "{\"obfuscation_map\": 4}",
        ] {
            let err = parse_map(text).unwrap_err();
            assert_eq!(err.code(), crate::exit::USAGE);
            assert!(!err.message().contains("CANARY"));
        }
    }
}
