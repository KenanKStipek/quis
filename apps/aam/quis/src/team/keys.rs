//! The public keys whose signature a team's guardrails must carry, compiled in: one in use and one for a change.
//!
//! **A test key comes only from the cargo feature `team-test-keys`, and never in a build without debug assertions.** The
//! seeds of the two in `conformance/aam/team.json` are known to anyone. No variable and no file adds a key.

use ed25519_dalek::VerifyingKey;
use sha2::{Digest, Sha256};

/// The keys of releases. Until there are any, no quis can join a team.
const RELEASE_KEYS: &[[u8; 32]] = &[];

/// The two of `team.json`.
#[cfg(all(feature = "team-test-keys", debug_assertions))]
const TEST_KEYS: &[[u8; 32]] = &[
    [
        0x03, 0xa1, 0x07, 0xbf, 0xf3, 0xce, 0x10, 0xbe, 0x1d, 0x70, 0xdd, 0x18, 0xe7, 0x4b, 0xc0, 0x99, 0x67, 0xe4, 0xd6, 0x30, 0x9b, 0xa5, 0x0d, 0x5f, 0x1d, 0xdc, 0x86, 0x64, 0x12, 0x55, 0x31,
        0xb8,
    ],
    [
        0x29, 0xac, 0xba, 0xe1, 0x41, 0xbc, 0xca, 0xf0, 0xb2, 0x2e, 0x1a, 0x94, 0xd3, 0x4d, 0x0b, 0xc7, 0x36, 0x1e, 0x52, 0x6d, 0x0b, 0xfe, 0x12, 0xc8, 0x97, 0x94, 0xbc, 0x93, 0x22, 0x96, 0x6d,
        0xd7,
    ],
];
#[cfg(not(all(feature = "team-test-keys", debug_assertions)))]
const TEST_KEYS: &[[u8; 32]] = &[];

/// A key's name in an answer: `team-` and 16 hex digits of its SHA-256.
pub fn id(key: &[u8; 32]) -> String {
    let digest = Sha256::digest(key);
    format!("team-{}", digest[..8].iter().map(|b| format!("{b:02x}")).collect::<String>())
}

fn all() -> impl Iterator<Item = &'static [u8; 32]> {
    RELEASE_KEYS.iter().chain(TEST_KEYS)
}

/// The key of this name, if this quis trusts one.
pub fn trusted(name: &str) -> Option<VerifyingKey> {
    all().find(|key| id(key) == name).and_then(|key| VerifyingKey::from_bytes(key).ok())
}

/// Whether this quis trusts any key: without one it can't join a team.
pub fn any() -> bool {
    all().next().is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn known_to_anyone() -> Vec<(String, [u8; 32])> {
        let of = |k: &serde_json::Value| (k["id"].as_str().unwrap().to_string(), crate::team::tests::hex_32(k["public_hex"].as_str().unwrap()));
        crate::team::tests::vectors()["keys"].as_array().unwrap().iter().map(of).collect()
    }

    /// In both profiles: what a release trusts holds neither.
    #[test]
    fn no_release_key_is_one_that_anyone_knows() {
        for (name, key) in known_to_anyone() {
            assert_eq!(id(&key), name);
            assert!(!RELEASE_KEYS.contains(&key), "{name}");
        }
        for key in RELEASE_KEYS {
            assert!(VerifyingKey::from_bytes(key).is_ok_and(|k| !k.is_weak()), "{} is no key", id(key));
        }
    }

    /// `cargo test --release` runs it too, with the feature on: the profile alone refuses both.
    #[test]
    fn only_a_debug_build_with_the_feature_trusts_the_test_keys() {
        let trusts = cfg!(all(feature = "team-test-keys", debug_assertions));
        for (name, _) in known_to_anyone() {
            assert_eq!(trusted(&name).is_some(), trusts, "{name}");
        }
        assert_eq!(any(), trusts || !RELEASE_KEYS.is_empty());
        assert!(trusted("team-0000000000000000").is_none());
    }
}
