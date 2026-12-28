//! A literal placeholder split by a removable invisible (`SECRET_<U+200B>1`) is sent whole once the
//! invisible is dropped (output fidelity), so the engine's numbering skips it as sent: a new secret
//! beside it is `SECRET_2`, never a second `SECRET_1` (2026-11-16).

use gate_core::{builtin_policy, process_with_policy, Action};

#[test]
fn a_split_literal_placeholder_is_never_a_new_secrets_name() {
    let policy = builtin_policy("aam.user").unwrap();
    // A tag character is smuggling (`aam.user` rejects it); the document policy censors and goes on.
    let document = builtin_policy("aam.document").unwrap();
    for inv in ['\u{200B}', '\u{00AD}', '\u{2060}', '\u{FEFF}', '\u{200D}', '\u{180E}', '\u{E0041}'] {
        let policy = if inv == '\u{E0041}' { &document } else { &policy };
        let v = process_with_policy(&format!("old SECRET_{inv}1 new sk-test-CANARY-0002"), policy);
        assert_ne!(v.action, Action::Reject, "U+{:04X}", inv as u32);
        assert_eq!(v.output_prompt.as_deref(), Some("old SECRET_1 new SECRET_2"), "U+{:04X}", inv as u32);
        let map = v.obfuscation_map.unwrap();
        assert_eq!(map.keys().collect::<Vec<_>>(), ["SECRET_2"], "U+{:04X}", inv as u32);
    }
}
