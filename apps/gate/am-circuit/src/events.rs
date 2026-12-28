//! The pre-load check: what a circuit document's YAML event stream holds, read before anything is
//! built from it ([`super::Circuit`] runs it before `electricity_yaml::load_yaml`).
//!
//! electricity-yaml charges an alias one node of its million-node budget whatever the anchored
//! value holds, and builds a separate copy for every place an alias names: 60 KB of one long
//! scalar, aliased 10⁵ times, is gigabytes before any check of ours sees the loaded value. A
//! cleaning circuit needs no anchor, alias, tag or `<<` merge key, and is one document, so this
//! check refuses all of them from saphyr-parser's events (the parser electricity-yaml composes
//! from), which name an anchor and an alias by number and never resolve one. A `&` or `*` inside a
//! quoted string is a scalar's text, never an event, so it passes. The same pass counts the
//! nodes against [`MAX_DOCUMENT_NODES`], so the node cap holds before electricity's composer runs.
//!
//! Each problem names a line and a column of the document and the kind of thing found there,
//! never its text.

use saphyr_parser::{Event, Parser};

use super::MAX_DOCUMENT_NODES;

/// The most problems one check reports: past them, the document is refused all the same.
const MAX_PROBLEMS: usize = 8;

/// Why the event stream is refused.
pub(crate) enum Refusal {
    /// The text doesn't parse as YAML.
    Invalid,
    /// It parses, but holds what a cleaning circuit never does: each problem names its place.
    Problems(Vec<String>),
}

/// Where in the container stack the next node goes.
enum Frame {
    Sequence,
    /// A mapping: whether its next node is a key.
    Mapping { key: bool },
}

/// Check `text` (the document as `electricity_yaml::load_yaml` reads it, a leading BOM stripped
/// as it strips it) before it is loaded. One pass, linear in the text, which the caller has
/// already capped at [`MAX_DOCUMENT_BYTES`](super::MAX_DOCUMENT_BYTES).
pub(crate) fn check(text: &str) -> Result<(), Refusal> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut problems = Vec::new();
    let mut frames: Vec<Frame> = Vec::new();
    let (mut nodes, mut documents) = (0usize, 0usize);
    for event in Parser::new_from_str(text) {
        let Ok((event, span)) = event else {
            return Err(Refusal::Invalid);
        };
        let mut found = |what: &str| problems.push(format!("line {}, column {}: {what}", span.start.line(), span.start.col() + 1));
        let node = matches!(event, Event::Scalar(..) | Event::SequenceStart(..) | Event::MappingStart(..) | Event::Alias(_));
        // Whether this node is a mapping's key.
        let key = match frames.last_mut() {
            Some(Frame::Mapping { key }) if node => {
                let this = *key;
                *key = !this;
                this
            }
            _ => false,
        };
        match &event {
            Event::DocumentStart(_) => {
                documents += 1;
                if documents > 1 {
                    found("a second document; a cleaning circuit is one document");
                }
            }
            Event::Alias(_) => found(ANCHORS),
            Event::Scalar(value, _, anchor, tag) => {
                if *anchor != 0 {
                    found(ANCHORS);
                }
                if tag.is_some() {
                    found(TAGS);
                }
                // `<<` merges a mapping when plain, and is still no key a circuit has when quoted.
                if key && value == "<<" {
                    found(MERGE);
                }
            }
            Event::SequenceStart(anchor, tag) | Event::MappingStart(anchor, tag) => {
                if *anchor != 0 {
                    found(ANCHORS);
                }
                if tag.is_some() {
                    found(TAGS);
                }
                frames.push(match event {
                    Event::SequenceStart(..) => Frame::Sequence,
                    _ => Frame::Mapping { key: true },
                });
            }
            Event::SequenceEnd | Event::MappingEnd => {
                frames.pop();
            }
            Event::StreamStart | Event::StreamEnd | Event::DocumentEnd | Event::Nothing => {}
        }
        nodes += usize::from(node);
        if nodes > MAX_DOCUMENT_NODES {
            found(&format!("the document holds more than {MAX_DOCUMENT_NODES} nodes; a cleaning circuit holds at most {MAX_DOCUMENT_NODES}"));
            break;
        }
        if problems.len() >= MAX_PROBLEMS {
            break;
        }
    }
    if problems.is_empty() {
        Ok(())
    } else {
        Err(Refusal::Problems(problems))
    }
}

const ANCHORS: &str = "an anchor or an alias (& or *); a cleaning circuit has no anchors, aliases, tags or merge keys";
const TAGS: &str = "a tag (!); a cleaning circuit has no anchors, aliases, tags or merge keys";
const MERGE: &str = "a merge key (<<); a cleaning circuit has no anchors, aliases, tags or merge keys";
