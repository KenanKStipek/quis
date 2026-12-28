//! The copies of the detection text the pattern and structural rules read besides the text itself: with
//! lookalikes folded to ASCII ([`crate::confusable`]), and each of those, the text included, with its
//! HTML comments removed, in each way to read them ([`crate::comments`]), and with all its
//! markup removed ([`crate::markup`]), which the phrase rules alone read. What a rule finds in one is
//! reported on the text. A text with escapes has the same copies of its second reading ([`crate::escapes::Reading`]).
//! A rule pack reads the text and the folded copies only (of both readings): its cost is estimated,
//! and circuits admitted, on those ([`crate::pack_texts`]).

use std::collections::{HashMap, HashSet};

use crate::comments::{Comments, Joined};
use crate::confusable::{self, Folded};
use crate::detect::{self, Signal};
use crate::escapes::Escapes;
use crate::markup::Markup;

/// The copies of one text: the folded ones, then the ones without comments, then the ones without
/// any markup. None for most texts.
pub(crate) struct Copies {
    folded: Vec<Folded>,
    /// Each with the folded copy it was made from (`None`: the text).
    joined: Vec<(Option<usize>, Joined)>,
    /// The first of `joined` without any markup.
    stripped: usize,
}

/// A signal's name and span, the key copies and added packs are deduplicated by.
type SignalKey = (String, Option<(usize, usize)>);

impl Copies {
    /// The copies of `text`, whose comments are `comments` and whose markup is `markup`.
    pub(crate) fn of(text: &str, comments: &Comments, markup: &Markup) -> Copies {
        let folded = confusable::fold(text);
        let mut joined: Vec<(Option<usize>, Joined)> = comments.readings.iter().map(|r| (None, Joined::without(text, r))).collect();
        for (i, copy) in folded.iter().enumerate() {
            let comments = comments.of_copy(&copy.text, |a, b| copy.folded_span(a, b));
            joined.extend(comments.readings.iter().map(|r| (Some(i), Joined::without(&copy.text, r))));
        }
        let stripped = joined.len();
        joined.extend(markup.copies(text, |a, b| (a, b)).into_iter().map(|copy| (None, copy)));
        for (i, copy) in folded.iter().enumerate() {
            joined.extend(markup.copies(&copy.text, |a, b| copy.folded_span(a, b)).into_iter().map(|joined| (Some(i), joined)));
        }
        Copies { folded, joined, stripped }
    }

    /// The texts of the copies a rule pack reads, the first ones.
    pub(crate) fn pack_texts(&self) -> impl Iterator<Item = &str> + '_ {
        self.folded.iter().map(|c| c.text.as_str())
    }

    /// What the baseline rules find in each copy of `text`, in order, with spans in the copy. Without the everyday
    /// sentences, as the text has them ([`detect::is_everyday`]); in text a person `typed`, with fewer wordings.
    pub(crate) fn patterns<'c>(&'c self, text: &'c str, typed: bool) -> impl Iterator<Item = Vec<Signal>> + 'c {
        let folded = self.folded.iter().map(move |c| detect::detect_in_copy(&c.text, Some(&c.mixed), typed));
        let (commented, stripped) = self.joined.split_at(self.stripped);
        folded
            .chain(commented.iter().map(move |(_, c)| detect::detect_joined(c, typed)))
            .chain(stripped.iter().map(move |(_, c)| detect::detect_phrases(c, typed)))
            .enumerate()
            .map(move |(k, mut signals)| {
                signals.retain(|s| !s.span.is_some_and(|(a, b)| detect::is_everyday(&s.name, text, self.on_text(k, a, b).0)));
                signals
            })
    }

    /// The span of the text that `[a, b)` of the copy `k` was.
    fn on_text(&self, k: usize, a: usize, b: usize) -> (usize, usize) {
        match k.checked_sub(self.folded.len()).map(|j| &self.joined[j]) {
            None => self.folded[k].original_span(a, b),
            Some((of, copy)) => {
                let (a, b) = copy.source_span(a, b);
                of.map_or((a, b), |i| self.folded[i].original_span(a, b))
            }
        }
    }

    /// `found`, per copy (of all of them, or of the first ones), as signals of the text, without those already `seen` (which takes the rest).
    /// A copy without comments reads most of the text a second time: what it finds counts only where
    /// the same rule hasn't found all of its words already (it can take more blank lines before a role
    /// there). A match that holds more than that may hold a second, split phrase.
    pub(crate) fn report(&self, found: Vec<Vec<Signal>>, seen: &mut Seen, out: &mut Vec<Signal>) {
        for (k, signals) in found.into_iter().enumerate() {
            let joined = k.checked_sub(self.folded.len()).map(|j| &self.joined[j]);
            let ranges = joined.map(|_| seen.ranges(&signals));
            for mut s in signals {
                if let Some((a, b)) = s.span {
                    s.span = Some(self.on_text(k, a, b));
                    if let (Some(ranges), Some((_, copy))) = (&ranges, joined) {
                        let words = copy.text[a..b].trim_start();
                        if detect::within(&ranges[s.name.as_str()], self.on_text(k, b - words.len(), b)) {
                            continue;
                        }
                    }
                }
                if seen.insert(&s) {
                    out.push(s);
                }
            }
        }
    }
}

/// The ranges of `text` the rules know: what the pattern and structural rules find in it and in its
/// copies, and its encodings of readable text, with comments through them or not, each with the comments
/// right before it, and the inside of each opening of a comment (`<!--`), which a deletion there would have
/// made. For a text the gate wrote.
pub(crate) fn phrases(text: &str) -> Vec<(usize, usize)> {
    let mapped = crate::offsets::map_input(text);
    let comments = Comments::of(text, &mapped.text, &mapped.map);
    let copies = Copies::of(&mapped.text, &comments, &Markup::of(text, &mapped.map));
    let mut signals = detect::detect_patterns(&mapped.text, false);
    let mut seen = Seen::new(&signals);
    copies.report(copies.patterns(&mapped.text, false).collect(), &mut seen, &mut signals);
    if let Some(reading) = crate::escapes::Reading::of(&mapped.text) {
        seen.join(reading.patterns(false), &reading.escapes, &mut signals);
    }
    let mut encoded = detect::encoded_text(&mapped.text);
    encoded.extend(detect::encoded_across(&mapped.text, &comments, &encoded));
    // A match right after a comment starts with it: a role opens a line there because of what stands,
    // or doesn't, before the comment.
    let mut opened: HashMap<usize, usize> = HashMap::new();
    for &(start, end) in comments.readings.iter().flatten() {
        opened.entry(end).and_modify(|s| *s = start.min(*s)).or_insert(start);
    }
    let from = |mut at: usize| {
        while let Some(&start) = opened.get(&at) {
            at = start;
        }
        at
    };
    let rules = signals.iter().filter_map(|s| s.span);
    let openings = mapped.text.match_indices("<!--").map(|(at, _)| (at + 1, at + 3));
    let inside = openings.filter_map(|(a, b)| mapped.map.to_input(text, a, b));
    rules.chain(encoded).filter_map(|(a, b)| mapped.map.to_input(text, from(a), b)).chain(inside).collect()
}

/// The signals reported so far. A set, so the cost stays linear in the number of matches.
pub(crate) struct Seen(HashSet<SignalKey>);

impl Seen {
    pub(crate) fn new(signals: &[Signal]) -> Seen {
        Seen(signals.iter().map(|s| (s.name.clone(), s.span)).collect())
    }

    /// Whether `signal` was not there yet.
    pub(crate) fn insert(&mut self, signal: &Signal) -> bool {
        self.0.insert((signal.name.clone(), signal.span))
    }

    /// Adds `second`, what the rules find in the second reading of the text ([`crate::escapes::Reading`], whose escapes are
    /// `escapes`), to `signals`: what they find in both counts once. Where the two disagree on where a phrase starts or ends,
    /// the second reading is right, since it knows that a line ends at `\n`.
    pub(crate) fn join(&mut self, second: Vec<Signal>, escapes: &Escapes, signals: &mut Vec<Signal>) {
        if second.is_empty() {
            return;
        }
        let mut of_name: HashMap<&str, Vec<(usize, usize)>> = HashMap::new();
        for s in &second {
            of_name.entry(&s.name).or_default().extend(s.span);
        }
        let of_name: HashMap<&str, Vec<(usize, usize)>> = of_name.into_iter().map(|(name, spans)| (name, detect::merge(spans))).collect();
        signals.retain(|s| {
            let (Some((start, end)), Some(spans)) = (s.span, of_name.get(s.name.as_str())) else { return true };
            let near = spans.get(spans.partition_point(|&(_, b)| b <= start)).filter(|&&(a, _)| a < end);
            let read_better = near.is_some_and(|&(a, b)| a <= start && end <= b && (a, b) != (start, end)) || near.is_some() && escapes.first_in(start, end).is_some();
            !read_better
        });
        // The same span again is no other find.
        let kept: HashSet<SignalKey> = signals.iter().map(|s| (s.name.clone(), s.span)).collect();
        for s in second {
            let key = (s.name.clone(), s.span);
            if !kept.contains(&key) {
                self.0.insert(key);
                signals.push(s);
            }
        }
    }

    /// The bytes covered by the signals of each name in `of`, as disjoint ranges.
    fn ranges(&self, of: &[Signal]) -> HashMap<String, Vec<(usize, usize)>> {
        let mut ranges: HashMap<String, Vec<(usize, usize)>> = of.iter().map(|s| (s.name.clone(), Vec::new())).collect();
        if !ranges.is_empty() {
            for (name, span) in &self.0 {
                if let (Some(ranges), Some(span)) = (ranges.get_mut(name), span) {
                    ranges.push(*span);
                }
            }
        }
        ranges.into_iter().map(|(name, r)| (name, detect::merge(r))).collect()
    }
}
