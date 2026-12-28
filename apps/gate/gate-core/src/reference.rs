//! The fixed pipeline as it was before it became the stages ([`crate::stages`]), kept as the oracle
//! the equality tests compare the stages against, byte for byte. Test-only. It is the function the
//! stages replaced, verbatim, but for the engine changes made since and applied to both: the union
//! members' stray keys (`parts`), the copies without HTML comments and markup
//! ([`crate::copies`]), an attack's whole sentence ([`crate::sentence`]), the second reading of a text with escapes
//! ([`crate::escapes`]), and the strings of JSON ([`crate::json`]).

use crate::comments::Comments;
use crate::copies::{Copies, Seen};
use crate::markup::Markup;
use crate::escapes::{Escapes, Reading};
use crate::sentence::Sentences;
use crate::{detect, enforce, mask, more_severe, normalize, offsets, rulepack, score, sensitive, statistical, Action, Judged, Policy, RulePack, Signal, SignalCategory, Verdict};

/// The fixed pipeline before the stages, through the term cache or a compiled set.
pub(crate) fn judge_with_terms(prompt: &str, policy: &Policy, pack: Option<&RulePack>, terms: &(impl sensitive::TermMatcher + ?Sized)) -> Judged {
    let normalized = normalize::normalize(prompt);
    let text = normalized.text.as_str();
    let toggles = policy.signal_toggles;
    let reading = Reading::of(text);

    // Sensitive spans first. Every pattern, structural and rule-pack check
    // reads the real text, so an injection or payload inside a secret-shaped
    // span (a PEM block, `api_key = "…"`) is still seen. Only the entropy and
    // encoded-payload checks read a copy with sensitive spans masked, and only
    // spans the policy replaces (obfuscate, redact, censor, reject by override
    // or critical flag): a secret that never reaches the model need not also
    // read as a payload, while one passed through unchanged still does.
    // A term set whose overlapping matches pass their bound rejects the
    // prompt (fail closed): no scan that could leave a term's bytes out.
    // Atomic placeholders (text an AAM plugin already cleaned): a value that
    // is exactly a placeholder the plugin emits is the plugin's, not a secret,
    // and nothing that only touches it joins it.
    let atomic = enforce::Atomic::new(&policy.custom_terms);
    let (mut found, terms_saturated) = if toggles.sensitive {
        let tokens = policy.atomic_placeholders.then_some(&atomic);
        match sensitive::detect_in_readings(text, &normalized.boundaries, reading.as_ref(), terms, toggles.names, tokens, &policy.treatment()) {
            Ok(found) => (crate::json::each_in_its_string(prompt, &normalized, found), false),
            Err(sensitive::TermsSaturated) => (Vec::new(), true),
        }
    } else {
        (Vec::new(), false)
    };
    if policy.atomic_placeholders {
        found.retain(|m| !enforce::is_placeholder_token(text, m.start, m.end, &atomic));
    }
    let replaced: Vec<&sensitive::SensitiveMatch> = found
        .iter()
        .filter(|m| {
            let probe = Signal {
                category: SignalCategory::Sensitive,
                name: m.name.to_string(),
                span: None,
                score: 0.0,
            };
            matches!(
                policy.forced_action(&probe),
                Some(Action::Obfuscate | Action::Redact | Action::Censor | Action::Reject)
            )
        })
        .collect();
    let mut masked_ranges: Vec<(usize, usize)> = replaced.iter().map(|m| (m.start, m.end)).collect();
    // Atomic placeholders: a placeholder stands for text the plugin already
    // replaced, so it is no more a payload than a replaced secret is.
    if policy.atomic_placeholders {
        masked_ranges.extend(enforce::placeholder_tokens(text, &atomic));
    }
    let masked = mask(text, &masked_ranges);

    let mut signals = normalized.signals;
    // Encodings of readable text (base64, hex, escapes), on the masked copy.
    let encoded = detect::encoded_text(&masked);
    signals.extend(detect::detect_patterns(text, policy.typed));
    signals.extend(detect::encoded_payloads(&encoded));
    let comments = Comments::of(prompt, text, &normalized.map);
    signals.extend(detect::encoded_payloads(&detect::encoded_across(&masked, &comments, &encoded)));
    if toggles.statistical {
        let artefacts = detect::artefact_spans(&masked, &encoded);
        signals.extend(statistical::detect_with(text, &masked, &encoded, &artefacts));
    }
    // A saturated pack's stand-ins for the rules its caps cut (span-less).
    let mut pack_cut: Vec<Signal> = Vec::new();
    if let Some(pack) = pack {
        let found = pack.detect(text);
        signals.extend(found.signals);
        pack_cut.extend(found.cut);
    }
    // Pattern, structural and rule-pack rules also read copies with
    // lookalikes folded to ASCII (UTS #39 skeletons, marks dropped), so
    // `iɡnore`, `ignօre` or `Ignöre` is still `ignore`, and copies with the
    // HTML comments removed; spans map back to the real text.
    let copies = Copies::of(text, &comments, &Markup::of(prompt, &normalized.map));
    let mut copies_found: Vec<Vec<Signal>> = copies.patterns(text, policy.typed).collect();
    if let Some(pack) = pack {
        for (found, text) in copies_found.iter_mut().zip(copies.pack_texts()) {
            let from_pack = pack.detect(text);
            found.extend(from_pack.signals);
            pack_cut.extend(from_pack.cut);
        }
    }
    let mut seen = Seen::new(&signals);
    copies.report(copies_found, &mut seen, &mut signals);
    // And all of it on the second reading of a text with escapes.
    if let Some(reading) = &reading {
        let mut plain = detect::detect_patterns(&reading.text, policy.typed);
        let mut per_copy: Vec<Vec<Signal>> = reading.copies.patterns(&reading.text, policy.typed).collect();
        if let Some(pack) = pack {
            let found = pack.detect(&reading.text);
            plain.extend(found.signals);
            pack_cut.extend(found.cut);
            for (found, text) in per_copy.iter_mut().zip(reading.copies.pack_texts()) {
                let from_pack = pack.detect(text);
                found.extend(from_pack.signals);
                pack_cut.extend(from_pack.cut);
            }
        }
        seen.join(reading.signals(plain, per_copy), &reading.escapes, &mut signals);
    }
    pack_cut.retain(|s| toggles.is_enabled(s.category));
    // The saturated signal stays while any rule it stands for is on.
    signals.retain(|s| toggles.is_enabled(s.category) || (s.name == rulepack::SATURATED_SIGNAL && !pack_cut.is_empty()));
    if terms_saturated {
        signals.push(Signal {
            category: SignalCategory::Sensitive,
            name: sensitive::TERM_SATURATED_SIGNAL.to_string(),
            span: None,
            score: 0.0,
        });
    }

    // Parallel to `signals`: the placeholder category of sensitive spans,
    // and their union's member categories.
    let mut categories: Vec<Option<String>> = vec![None; signals.len()];
    let mut members: Vec<Vec<String>> = vec![Vec::new(); signals.len()];
    let mut parts: Vec<Vec<crate::stages::PartKey>> = vec![Vec::new(); signals.len()];
    let part_tokens = crate::stages::PartTokens::new(text, policy.atomic_placeholders.then_some(&atomic));
    for m in found {
        parts.push(part_tokens.keys(&m));
        signals.push(Signal {
            category: SignalCategory::Sensitive,
            name: m.name.to_string(),
            span: Some((m.start, m.end)),
            // Sensitive data says what a prompt contains, not how hostile it
            // is: it never raises the risk score. Policies act on it through
            // category overrides (`sensitive → obfuscate`).
            score: 0.0,
        });
        categories.push(Some(m.category));
        members.push(m.members);
    }

    let risk_score = score(&signals);
    // What the matches a pack's caps cut would have got: the saturated
    // signal, which spans every match not recorded, takes at least that.
    let cut_action = pack_cut.iter().map(|s| policy.action_in_own_text(risk_score, s)).reduce(more_severe);
    let action = if terms_saturated {
        Action::Reject
    } else {
        let decided = policy.decide_own_text(risk_score, &signals);
        cut_action.map_or(decided, |cut| more_severe(decided, cut))
    };

    // Output fidelity: spans go back to the prompt as sent, widened
    // to whole normalization segments, and enforcement rewrites only them.
    let mut detection_spans: Vec<Option<(usize, usize)>> = signals.iter().map(|s| s.span).collect();
    // Atomic placeholders: no span starts or ends inside a word that holds one,
    // so a placeholder is enforced whole or not at all. Any placeholder shape
    // counts here, not only what the plugin emits: widening only enforces
    // more, and it keeps a span out of a local file term's placeholder too.
    let tokens = if policy.atomic_placeholders { enforce::placeholder_runs(prompt) } else { Vec::new() };
    let escapes = Escapes::of(prompt);
    let sentences = Sentences::of(prompt, &escapes);
    let mut wholes = Vec::new();
    for s in &mut signals {
        let taken = policy.whole_sentences && matches!(policy.action_in_own_text(risk_score, s), Action::Censor | Action::Redact);
        let takes = s.takes().filter(|_| taken && s.span.is_some_and(|(a, b)| a < b));
        wholes.push(takes.is_some());
        if let Some((a, b)) = s.span {
            let (a, b) = normalized.map.span_to_input(prompt, a, b);
            let (mut a, mut b) = escapes.whole(prompt, a, b);
            if let Some(mut takes) = takes {
                takes.cut = policy.atomic_placeholders;
                (a, b) = sentences.around(a, b, takes);
            }
            s.span = Some(enforce::widen_to_tokens(&tokens, a, b));
        }
    }
    let json = crate::json::Strings::of(prompt);
    let mut more = Vec::new();
    let spans: Vec<enforce::ActionSpan> = signals
        .iter_mut()
        .zip(categories.into_iter().zip(members).zip(parts))
        .zip(detection_spans.iter().zip(&wholes))
        .filter_map(|((signal, ((category, members), parts)), (detected, &whole))| {
            let (start, end) = signal.span?;
            let mut action = policy.action_in_own_text(risk_score, signal);
            if signal.name == rulepack::SATURATED_SIGNAL {
                action = cut_action.map_or(action, |cut| more_severe(action, cut));
            }
            // The stray pass's key: an obfuscated span's text, or a replaced sensitive span's.
            let detection = match (action, *detected) {
                (Action::Obfuscate, Some((a, b))) => text[a..b].to_string(),
                (Action::Redact | Action::Censor, Some((a, b))) if category.is_some() => text[a..b].to_string(),
                _ => String::new(),
            };
            let from_names = signal.name == sensitive::PERSON_SIGNAL;
            // In JSON, what is taken out is taken out of its strings, each a signal of its own.
            let mut pieces = vec![(start, end)];
            if category.is_none() && !matches!(action, Action::Allow | Action::Reject) {
                pieces = crate::stages::in_json(&json, start, end);
            }
            signal.span = Some(pieces.first().copied().unwrap_or((start, end)));
            more.extend(pieces.iter().skip(1).map(|&piece| (Signal { span: Some(piece), ..signal.clone() }, *detected)));
            let span = enforce::ActionSpan { start, end, action, category, detection, from_names, members, parts, whole };
            // An enforced span takes the invisibles around it along.
            let absorbed = move |(start, end)| {
                let (start, end) = if start < end { offsets::absorb_invisibles(prompt, start, end) } else { (start, end) };
                enforce::ActionSpan { start, end, ..span.clone() }
            };
            Some(pieces.into_iter().map(absorbed))
        })
        .flatten()
        .collect();
    for (signal, detected) in more {
        signals.push(signal);
        detection_spans.push(detected);
    }
    let input = enforce::InputMap { text: &normalized.text, map: &normalized.map, boundaries: &normalized.boundaries };
    let mut enforced = enforce::apply_mapped(action, prompt, &spans, &normalized.removals, Some(input));
    let action = crate::stages::stray_saturated(action, &mut signals, &mut enforced, false);

    let verdict = Verdict {
        action,
        risk_score,
        signals,
        output_prompt: enforced.output,
        obfuscation_map: enforced.map,
        policy_id: policy.id.clone(),
        policy_version: policy.version.clone(),
        members: enforced.members,
    };
    Judged {
        verdict,
        runs: enforced.runs,
        strays: enforced.strays,
        detection_spans,
    }
}
