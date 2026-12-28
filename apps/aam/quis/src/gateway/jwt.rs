//! Offline OIDC JWT validation: the signature against the
//! issuer's JWKS with an allowed algorithm — `RS256` and/or `ES256`, never
//! `none` or `HS*` —, `iss`, `aud` (required), `exp` and `nbf` with a skew.
//! The principal is the first configured claim present (`oid`, then `sub`).
//!
//! Errors are kinds, never the token or a claim's value: they are logged.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use ring::signature::{self, RsaPublicKeyComponents, UnparsedPublicKey};
use serde_json::Value;

use super::config::Oidc;

/// Largest token considered at all.
const MAX_TOKEN: usize = 16 * 1024;

/// Why a token was refused. Logged by name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JwtError {
    /// Not three base64url parts of JSON.
    Malformed,
    /// `alg` is not on the allowlist (`none`, `HS*`, …) or `crit` is set.
    Algorithm,
    /// No key with that `kid` (or none fits the algorithm).
    UnknownKey,
    Signature,
    Issuer,
    Audience,
    Expired,
    NotYetValid,
    /// No `exp`, or a time claim that is not a number.
    MissingTime,
    /// No principal claim, or one that is not 1–256 visible characters.
    Principal,
}

impl JwtError {
    pub fn name(self) -> &'static str {
        match self {
            JwtError::Malformed => "malformed",
            JwtError::Algorithm => "algorithm",
            JwtError::UnknownKey => "unknown_key",
            JwtError::Signature => "signature",
            JwtError::Issuer => "issuer",
            JwtError::Audience => "audience",
            JwtError::Expired => "expired",
            JwtError::NotYetValid => "not_yet_valid",
            JwtError::MissingTime => "missing_exp",
            JwtError::Principal => "principal_claim",
        }
    }
}

#[derive(Debug, Clone)]
enum KeyMaterial {
    Rsa { n: Vec<u8>, e: Vec<u8> },
    /// Uncompressed SEC1 point: 0x04 ‖ x ‖ y.
    P256(Vec<u8>),
}

#[derive(Debug, Clone)]
struct Key {
    kid: Option<String>,
    /// The JWK's own `alg`, when it names one.
    alg: Option<String>,
    material: KeyMaterial,
}

impl Key {
    fn fits(&self, alg: &str) -> bool {
        let kind_ok = matches!(
            (&self.material, alg),
            (KeyMaterial::Rsa { .. }, "RS256") | (KeyMaterial::P256(_), "ES256")
        );
        kind_ok && self.alg.as_deref().is_none_or(|a| a == alg)
    }

    fn verify(&self, alg: &str, message: &[u8], sig: &[u8]) -> bool {
        match (&self.material, alg) {
            (KeyMaterial::Rsa { n, e }, "RS256") => RsaPublicKeyComponents { n, e }
                .verify(&signature::RSA_PKCS1_2048_8192_SHA256, message, sig)
                .is_ok(),
            (KeyMaterial::P256(point), "ES256") => UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_FIXED, point)
                .verify(message, sig)
                .is_ok(),
            _ => false,
        }
    }
}

/// A parsed JWKS: the signing keys quis can use (RSA, EC P-256). Others are skipped.
#[derive(Debug, Clone, Default)]
pub struct Keys {
    keys: Vec<Key>,
}

impl Keys {
    pub fn len(&self) -> usize {
        self.keys.len()
    }

    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }
}

fn b64(field: &Value) -> Option<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(field.as_str()?.trim_end_matches('=')).ok()
}

/// Parse a JWKS document. Keys that are not for signatures, or of a kind
/// quis does not verify, are skipped; a set with no usable key is an error.
pub fn parse_jwks(json: &[u8]) -> Result<Keys, String> {
    let doc: Value = serde_json::from_slice(json).map_err(|_| "the key set is not JSON".to_string())?;
    let Some(entries) = doc["keys"].as_array() else {
        return Err("the key set has no keys array".into());
    };
    let mut keys = Vec::new();
    for jwk in entries {
        if jwk.get("use").is_some_and(|u| u != "sig") {
            continue;
        }
        let material = match (jwk["kty"].as_str(), jwk["crv"].as_str()) {
            (Some("RSA"), _) => match (b64(&jwk["n"]), b64(&jwk["e"])) {
                (Some(n), Some(e)) if !n.is_empty() && !e.is_empty() => KeyMaterial::Rsa { n, e },
                _ => continue,
            },
            (Some("EC"), Some("P-256")) => match (b64(&jwk["x"]), b64(&jwk["y"])) {
                (Some(x), Some(y)) if x.len() == 32 && y.len() == 32 => {
                    let mut point = vec![4u8];
                    point.extend(x);
                    point.extend(y);
                    KeyMaterial::P256(point)
                }
                _ => continue,
            },
            _ => continue,
        };
        keys.push(Key {
            kid: jwk["kid"].as_str().map(str::to_string),
            alg: jwk["alg"].as_str().map(str::to_string),
            material,
        });
    }
    if keys.is_empty() {
        return Err("the key set holds no RSA or P-256 signing key".into());
    }
    Ok(Keys { keys })
}

/// Validate `token` against `keys` and `config` at `now` (Unix seconds);
/// the principal on success.
pub fn validate(token: &str, keys: &Keys, config: &Oidc, now: u64) -> Result<String, JwtError> {
    if token.len() > MAX_TOKEN {
        return Err(JwtError::Malformed);
    }
    let mut parts = token.split('.');
    let (Some(h), Some(p), Some(s), None) = (parts.next(), parts.next(), parts.next(), parts.next()) else {
        return Err(JwtError::Malformed);
    };
    let decode = |part: &str| URL_SAFE_NO_PAD.decode(part).map_err(|_| JwtError::Malformed);
    let header: Value = serde_json::from_slice(&decode(h)?).map_err(|_| JwtError::Malformed)?;
    let alg = header["alg"].as_str().ok_or(JwtError::Algorithm)?;
    // The allowlist is the configured one, itself only RS256/ES256: `none`
    // and HS* (a public key used as an HMAC secret) never get this far.
    if !config.algorithms.iter().any(|a| a == alg) || !matches!(alg, "RS256" | "ES256") {
        return Err(JwtError::Algorithm);
    }
    if header.get("crit").is_some() {
        return Err(JwtError::Algorithm);
    }
    let sig = decode(s)?;
    let message = &token.as_bytes()[..h.len() + 1 + p.len()];
    let kid = header.get("kid").map(|k| k.as_str().ok_or(JwtError::Malformed)).transpose()?;
    let mut candidates = keys
        .keys
        .iter()
        .filter(|k| k.fits(alg) && kid.is_none_or(|kid| k.kid.as_deref() == Some(kid)))
        .peekable();
    if candidates.peek().is_none() {
        return Err(JwtError::UnknownKey);
    }
    if !candidates.any(|k| k.verify(alg, message, &sig)) {
        return Err(JwtError::Signature);
    }
    let claims: Value = serde_json::from_slice(&decode(p)?).map_err(|_| JwtError::Malformed)?;
    if claims["iss"].as_str() != Some(config.issuer.as_str()) {
        return Err(JwtError::Issuer);
    }
    let audience_ok = match &claims["aud"] {
        Value::String(a) => config.audiences.iter().any(|x| x == a),
        Value::Array(list) => list
            .iter()
            .filter_map(Value::as_str)
            .any(|a| config.audiences.iter().any(|x| x == a)),
        _ => false,
    };
    if !audience_ok {
        return Err(JwtError::Audience);
    }
    let skew = config.clock_skew.as_secs();
    let time = |name: &str| -> Result<Option<u64>, JwtError> {
        match claims.get(name) {
            None => Ok(None),
            Some(v) => v
                .as_f64()
                .filter(|t| t.is_finite() && *t >= 0.0)
                .map(|t| Some(t as u64))
                .ok_or(JwtError::MissingTime),
        }
    };
    let exp = time("exp")?.ok_or(JwtError::MissingTime)?;
    if now > exp.saturating_add(skew) {
        return Err(JwtError::Expired);
    }
    if let Some(nbf) = time("nbf")? {
        if now.saturating_add(skew) < nbf {
            return Err(JwtError::NotYetValid);
        }
    }
    // Named by its claim: `oid` and `sub` values are separate namespaces.
    config
        .principal_claims
        .iter()
        .find_map(|c| claims.get(c).and_then(Value::as_str).map(|v| (c, v)))
        .filter(|(_, v)| (1..=256).contains(&v.len()) && v.bytes().all(|b| b.is_ascii_graphic()))
        .map(|(c, v)| format!("{c}:{v}"))
        .ok_or(JwtError::Principal)
}

/// Unix seconds now.
pub fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

#[cfg(test)]
fn kids(keys: &Keys) -> std::collections::HashMap<String, usize> {
    let mut out = std::collections::HashMap::new();
    for k in &keys.keys {
        if let Some(kid) = &k.kid {
            *out.entry(kid.clone()).or_insert(0) += 1;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gateway::config::JwksSource;
    use ring::rand::SystemRandom;
    use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};
    use serde_json::json;
    use std::time::Duration;

    fn config() -> Oidc {
        Oidc {
            issuer: "https://idp.example.com/tenant/v2.0".into(),
            audiences: vec!["desktop-client".into()],
            jwks: JwksSource::File("/dev/null".into()),
            jwks_refresh: Duration::from_secs(3600),
            algorithms: vec!["RS256".into(), "ES256".into()],
            principal_claims: vec!["oid".into(), "sub".into()],
            clock_skew: Duration::from_secs(60),
        }
    }

    struct Es {
        pair: EcdsaKeyPair,
        rng: SystemRandom,
    }

    impl Es {
        fn new() -> Self {
            let rng = SystemRandom::new();
            let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
            let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng).unwrap();
            Es { pair, rng }
        }

        fn jwk(&self, kid: &str) -> Value {
            let point = self.pair.public_key().as_ref();
            json!({"kty": "EC", "crv": "P-256", "kid": kid, "use": "sig",
                "x": URL_SAFE_NO_PAD.encode(&point[1..33]), "y": URL_SAFE_NO_PAD.encode(&point[33..65])})
        }

        fn sign(&self, header: &Value, claims: &Value) -> String {
            let msg = format!(
                "{}.{}",
                URL_SAFE_NO_PAD.encode(header.to_string()),
                URL_SAFE_NO_PAD.encode(claims.to_string())
            );
            let sig = self.pair.sign(&self.rng, msg.as_bytes()).unwrap();
            format!("{msg}.{}", URL_SAFE_NO_PAD.encode(sig.as_ref()))
        }
    }

    fn claims(now: u64) -> Value {
        json!({"iss": "https://idp.example.com/tenant/v2.0", "aud": "desktop-client",
            "sub": "user-sub-1", "oid": "00000000-0000-0000-0000-00000000000a",
            "exp": now + 3600, "nbf": now - 10, "iat": now - 10})
    }

    #[test]
    fn es256_tokens_and_every_refusal() {
        let es = Es::new();
        let keys = parse_jwks(json!({"keys": [es.jwk("k1")]}).to_string().as_bytes()).unwrap();
        let c = config();
        let now = 1_900_000_000;
        let header = json!({"alg": "ES256", "kid": "k1", "typ": "JWT"});
        let ok = es.sign(&header, &claims(now));
        assert_eq!(validate(&ok, &keys, &c, now).unwrap(), "oid:00000000-0000-0000-0000-00000000000a");

        let with = |f: &dyn Fn(&mut Value)| {
            let mut cl = claims(now);
            f(&mut cl);
            es.sign(&header, &cl)
        };
        let cases: Vec<(String, JwtError)> = vec![
            (with(&|c| c["aud"] = json!("other-app")), JwtError::Audience),
            (with(&|c| c["aud"] = json!(["a", "b"])), JwtError::Audience),
            (with(&|c| {
                c.as_object_mut().unwrap().remove("aud");
            }), JwtError::Audience),
            (with(&|c| c["iss"] = json!("https://evil.example.com")), JwtError::Issuer),
            (with(&|c| c["exp"] = json!(now - 61)), JwtError::Expired),
            (with(&|c| c["nbf"] = json!(now + 61)), JwtError::NotYetValid),
            (with(&|c| {
                c.as_object_mut().unwrap().remove("exp");
            }), JwtError::MissingTime),
            (with(&|c| {
                c.as_object_mut().unwrap().remove("oid");
                c.as_object_mut().unwrap().remove("sub");
            }), JwtError::Principal),
            (es.sign(&json!({"alg": "ES256", "kid": "k2"}), &claims(now)), JwtError::UnknownKey),
            (es.sign(&json!({"alg": "ES256", "kid": "k1", "crit": ["x"]}), &claims(now)), JwtError::Algorithm),
            ("a.b".into(), JwtError::Malformed),
        ];
        for (token, want) in cases {
            assert_eq!(validate(&token, &keys, &c, now), Err(want));
        }
        // Within the skew.
        assert!(validate(&with(&|c| c["exp"] = json!(now - 59)), &keys, &c, now).is_ok());
        // An array audience with ours in it; `sub` when there is no `oid`.
        let t = with(&|c| {
            c["aud"] = json!(["x", "desktop-client"]);
            c.as_object_mut().unwrap().remove("oid");
        });
        assert_eq!(validate(&t, &keys, &c, now).unwrap(), "sub:user-sub-1");
        // The claims are separate namespaces: an `oid` equal to someone's `sub`
        // is another principal; a non-string `oid` falls back to `sub`, named so.
        let t = with(&|c| {
            c["oid"] = json!("user-sub-1");
        });
        assert_eq!(validate(&t, &keys, &c, now).unwrap(), "oid:user-sub-1");
        let t = with(&|c| {
            c["oid"] = json!(42);
        });
        assert_eq!(validate(&t, &keys, &c, now).unwrap(), "sub:user-sub-1");
        // A tampered payload.
        let mut parts: Vec<String> = ok.split('.').map(str::to_string).collect();
        let mut cl = claims(now);
        cl["oid"] = json!("someone-else");
        parts[1] = URL_SAFE_NO_PAD.encode(cl.to_string());
        assert_eq!(validate(&parts.join("."), &keys, &c, now), Err(JwtError::Signature));
    }

    #[test]
    fn none_and_hmac_are_never_accepted() {
        let es = Es::new();
        let keys = parse_jwks(json!({"keys": [es.jwk("k1")]}).to_string().as_bytes()).unwrap();
        let mut c = config();
        let now = 1_900_000_000;
        let body = URL_SAFE_NO_PAD.encode(claims(now).to_string());
        for alg in ["none", "None", "HS256", "HS384", "HS512", "PS256", "RS512"] {
            let header = URL_SAFE_NO_PAD.encode(json!({"alg": alg, "kid": "k1"}).to_string());
            for sig in ["", "c2ln"] {
                let token = format!("{header}.{body}.{sig}");
                assert_eq!(validate(&token, &keys, &c, now), Err(JwtError::Algorithm), "{alg}");
            }
        }
        // Even if a config somehow listed them.
        c.algorithms = vec!["none".into(), "HS256".into()];
        let header = URL_SAFE_NO_PAD.encode(json!({"alg": "HS256"}).to_string());
        assert_eq!(validate(&format!("{header}.{body}.x"), &keys, &c, now), Err(JwtError::Algorithm));
        // ES256 not allowed by this config.
        c.algorithms = vec!["RS256".into()];
        let t = es.sign(&json!({"alg": "ES256", "kid": "k1"}), &claims(now));
        assert_eq!(validate(&t, &keys, &c, now), Err(JwtError::Algorithm));
    }

    #[test]
    fn jwks_parsing() {
        assert!(parse_jwks(b"not json").is_err());
        assert!(parse_jwks(br#"{"keys": []}"#).is_err());
        assert!(parse_jwks(br#"{"keys": [{"kty": "oct", "k": "c2VjcmV0"}]}"#).is_err(), "symmetric keys are skipped");
        let es = Es::new();
        let mut enc = es.jwk("enc");
        enc["use"] = json!("enc");
        let keys = parse_jwks(json!({"keys": [enc, es.jwk("sig")]}).to_string().as_bytes()).unwrap();
        assert_eq!(keys.len(), 1);
        assert_eq!(kids(&keys).keys().collect::<Vec<_>>(), ["sig"]);
    }
}
