//! A person's computer in their team (the rules byte for byte: `conformance/aam/team.json`). An admin sets the guardrails
//! once; quis keeps them here, follows changes, tells its person, and sends one report for each finished day if the team
//! asked for it and the person was told.
//!
//! - **The team can only make this computer stricter:** the stricter of its and the person's own settings holds
//!   ([`follow`]).
//! - **What comes down is signed** ([`document`], [`keys`]) and kept in a folder of its own ([`store`]), so that it holds
//!   offline.
//! - **What goes up** is made in [`report`], from closed names and counts, and nowhere else.
//! - **Never in a log line:** a word, a code, a key, the computer's name.

pub mod document;
pub mod follow;
pub mod gate;
pub mod keys;
pub mod report;
pub mod says;
pub mod store;
pub mod sync;
pub mod view;

pub use follow::{refusing, Use};
pub use store::Folder;

/// A code as a person types it: ten of Crockford's 32 letters and digits. Spaces and hyphens don't count, nor small or
/// capital, and O is 0, I and L are 1. `None`: it can't be one.
pub fn typed_code(text: &str) -> Option<String> {
    let of = |c: char| match c.to_ascii_uppercase() {
        'O' => '0',
        'I' | 'L' => '1',
        c => c,
    };
    let code: String = text.chars().filter(|c| !" -\t\r\n".contains(*c)).map(of).collect();
    (code.chars().count() == 10 && code.bytes().all(|b| b"0123456789ABCDEFGHJKMNPQRSTVWXYZ".contains(&b))).then_some(code)
}

/// [`typed_code`], also out of the command that the console gives to copy: `quis team join 7K3QX-9MZ2T`.
pub fn code_or_command(text: &str) -> Option<String> {
    let mut rest = text.trim_start();
    for word in ["quis", "team", "join"] {
        let Some((_, more)) = rest.split_once(char::is_whitespace).filter(|(first, _)| first.eq_ignore_ascii_case(word)) else {
            return typed_code(text);
        };
        rest = more.trim_start();
    }
    typed_code(rest)
}

/// The computer's name as its person typed it: one line of 1 to 64 characters with a letter or a digit among them, as the
/// gate takes it.
pub fn typed_name(text: &str) -> Option<String> {
    let name = text.trim();
    // Marks that turn the text around them, and other ends of a line.
    let odd = |c: char| c.is_control() || matches!(c, '\u{61c}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}');
    let fits = name.chars().count() <= 64 && name.chars().any(char::is_alphanumeric) && !name.chars().any(odd);
    fits.then(|| name.to_string())
}

#[cfg(test)]
pub(crate) mod tests;
