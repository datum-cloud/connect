//! Connector device-key tokens for managed gateways.
//!
//! A managed gateway authenticates a device by the Connector key it already
//! publishes as `spec.publicKey`. The daemon signs one short-lived token per
//! CONNECT-IP request; the gateway checks the signature against the key in
//! its authorization record. The token only opens the session and is never
//! renewed.
//!
//! Wire form, shared with the Galactic gateway:
//!
//! ```text
//! dck1.<P>.<S>
//! ```
//!
//! `P` is base64url without padding of a UTF-8 JSON object, and `S` is the
//! same encoding of the Ed25519 signature over the ASCII bytes of `dck1.<P>`.
//! The object has exactly the members `key`, `vpc`, `aud`, `iat`, `exp` and
//! `nonce`.

use std::time::Duration;

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use iroh::SecretKey;
use serde::Serialize;
use thiserror::Error;
use url::Url;

/// Starts every key token.
pub const PREFIX: &str = "dck1.";
/// Lifetime of a token the daemon signs. The gateway accepts at most 300
/// seconds and allows 60 seconds of clock error on either side.
pub const LIFETIME: Duration = Duration::from_secs(120);
/// The longest lifetime the gateway accepts.
pub const MAX_LIFETIME: Duration = Duration::from_secs(300);

const NONCE_BYTES: usize = 16;
const MAX_NONCE_BYTES: usize = 64;
const MAX_FIELD_BYTES: usize = 512;
const MAX_TOKEN_BYTES: usize = 2048;

#[derive(Debug, Error, Eq, PartialEq)]
pub enum KeyTokenError {
    #[error("gateway authority has no hostname a key token can name")]
    InvalidAudience,
    #[error("VPC selector is empty or too long for a key token")]
    InvalidVpc,
    #[error("key token issue time or lifetime is out of range")]
    InvalidLifetime,
    #[error("key token nonce must be 16 to 64 bytes")]
    InvalidNonce,
    #[error("key token is too long")]
    TooLong,
}

/// The token payload. Member order is the order the gateway's test vector
/// uses; the signature covers the encoded payload exactly as sent.
#[derive(Serialize)]
struct Claims<'a> {
    key: &'a str,
    vpc: &'a str,
    aud: &'a str,
    iat: i64,
    exp: i64,
    nonce: &'a str,
}

/// The `aud` claim for a gateway authority: its hostname, lowercase, without
/// a port. IPv6 literals are refused because the gateway refuses them.
pub fn audience(authority: &str) -> Result<String, KeyTokenError> {
    let url =
        Url::parse(&format!("https://{authority}")).map_err(|_| KeyTokenError::InvalidAudience)?;
    let host = url
        .host_str()
        .ok_or(KeyTokenError::InvalidAudience)?
        .to_ascii_lowercase();
    if host.is_empty()
        || host.len() > MAX_FIELD_BYTES
        || host.contains([':', '/', '[', ']'])
        || !url.username().is_empty()
        || url.password().is_some()
        || url.path() != "/"
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(KeyTokenError::InvalidAudience);
    }
    Ok(host)
}

/// Sign a fresh token for one CONNECT-IP request to `authority` carrying
/// `vpc` as its `Galactic-VPC` header. Call this once per connection attempt.
pub fn sign(key: &SecretKey, vpc: &str, authority: &str) -> Result<String, KeyTokenError> {
    sign_at(
        key,
        vpc,
        authority,
        chrono::Utc::now().timestamp(),
        LIFETIME,
        &rand::random::<[u8; NONCE_BYTES]>(),
    )
}

/// Sign a token with an explicit issue time and nonce.
pub fn sign_at(
    key: &SecretKey,
    vpc: &str,
    authority: &str,
    issued_at: i64,
    lifetime: Duration,
    nonce: &[u8],
) -> Result<String, KeyTokenError> {
    let audience = audience(authority)?;
    if vpc.is_empty() || vpc.len() > MAX_FIELD_BYTES {
        return Err(KeyTokenError::InvalidVpc);
    }
    if !(NONCE_BYTES..=MAX_NONCE_BYTES).contains(&nonce.len()) {
        return Err(KeyTokenError::InvalidNonce);
    }
    let lifetime = i64::try_from(lifetime.as_secs()).map_err(|_| KeyTokenError::InvalidLifetime)?;
    if issued_at <= 0 || lifetime <= 0 || lifetime > MAX_LIFETIME.as_secs() as i64 {
        return Err(KeyTokenError::InvalidLifetime);
    }
    let expires = issued_at
        .checked_add(lifetime)
        .ok_or(KeyTokenError::InvalidLifetime)?;
    let payload = serde_json::to_vec(&Claims {
        key: &key.public().to_string(),
        vpc,
        aud: &audience,
        iat: issued_at,
        exp: expires,
        nonce: &URL_SAFE_NO_PAD.encode(nonce),
    })
    .expect("key token claims serialize");
    let signed = format!("{PREFIX}{}", URL_SAFE_NO_PAD.encode(payload));
    let signature = key.sign(signed.as_bytes());
    let token = format!("{signed}.{}", URL_SAFE_NO_PAD.encode(signature.to_bytes()));
    if token.len() > MAX_TOKEN_BYTES {
        return Err(KeyTokenError::TooLong);
    }
    Ok(token)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Galactic's interoperability vector
    // (internal/edge/masque/authority/keytoken_test.go): the key of seed
    // 0x00..0x1f signing these claims must produce VECTOR_TOKEN byte for byte.
    const VECTOR_PUBLIC_KEY: &str =
        "03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8";
    const VECTOR_PAYLOAD: &str = concat!(
        r#"{"key":"03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8","#,
        r#""vpc":"tenant/vpc","aud":"gateway.example.com","iat":1798761600,"#,
        r#""exp":1798761900,"nonce":"AAECAwQFBgcICQoLDA0ODw"}"#
    );
    const VECTOR_TOKEN: &str = concat!(
        "dck1.eyJrZXkiOiIwM2ExMDdiZmYzY2UxMGJlMWQ3MGRkMThlNzRiYzA5OTY3ZTRkNjMwOWJhNTBkNWYxZGRjODY2NDEy",
        "NTUzMWI4IiwidnBjIjoidGVuYW50L3ZwYyIsImF1ZCI6ImdhdGV3YXkuZXhhbXBsZS5jb20iLCJpYXQiOjE3OTg3NjE2MDAsImV4cCI6MTc5",
        "ODc2MTkwMCwibm9uY2UiOiJBQUVDQXdRRkJnY0lDUW9MREEwT0R3In0.1TBwQ76HHWymcrDmHg3FeDXkHe369HGsFjrs4gC01zcuyOn4T2tz",
        "b_ji6-fZ6NO-It4xHjVawODt9E8pk8L3DQ"
    );
    const VECTOR_ISSUED: i64 = 1_798_761_600;

    fn vector_key() -> SecretKey {
        SecretKey::from_bytes(&std::array::from_fn(|index| index as u8))
    }

    fn vector_nonce() -> [u8; 16] {
        std::array::from_fn(|index| index as u8)
    }

    fn parts(token: &str) -> (Vec<u8>, Vec<u8>) {
        let rest = token.strip_prefix(PREFIX).unwrap();
        let (payload, signature) = rest.split_once('.').unwrap();
        (
            URL_SAFE_NO_PAD.decode(payload).unwrap(),
            URL_SAFE_NO_PAD.decode(signature).unwrap(),
        )
    }

    #[test]
    fn matches_the_gateway_test_vector_byte_for_byte() {
        let key = vector_key();
        assert_eq!(key.public().to_string(), VECTOR_PUBLIC_KEY);
        let token = sign_at(
            &key,
            "tenant/vpc",
            "gateway.example.com",
            VECTOR_ISSUED,
            MAX_LIFETIME,
            &vector_nonce(),
        )
        .unwrap();
        assert_eq!(token, VECTOR_TOKEN);
        assert_eq!(parts(&token).0, VECTOR_PAYLOAD.as_bytes());
    }

    #[test]
    fn signature_covers_the_prefixed_payload_and_verifies() {
        let key = SecretKey::generate();
        let token = sign(&key, "ns/vpc", "Gateway.Example.com:8443").unwrap();
        let (signed, signature) = token.rsplit_once('.').unwrap();
        assert!(signed.starts_with(PREFIX));
        assert!(!token.contains('=') && !token.contains('+') && !token.contains('/'));
        let signature: [u8; 64] = URL_SAFE_NO_PAD
            .decode(signature)
            .unwrap()
            .try_into()
            .unwrap();
        key.public()
            .verify(signed.as_bytes(), &iroh::Signature::from_bytes(&signature))
            .unwrap();
    }

    #[test]
    fn payload_has_exactly_the_contract_members() {
        let key = SecretKey::generate();
        let before = chrono::Utc::now().timestamp();
        let token = sign(&key, "ns/vpc", "Gateway.Example.com:8443").unwrap();
        let claims: serde_json::Map<String, serde_json::Value> =
            serde_json::from_slice(&parts(&token).0).unwrap();
        assert_eq!(
            claims.keys().map(String::as_str).collect::<Vec<_>>(),
            ["aud", "exp", "iat", "key", "nonce", "vpc"]
        );
        assert_eq!(claims["key"], key.public().to_string());
        assert_eq!(claims["key"].as_str().unwrap().len(), 64);
        assert_eq!(claims["vpc"], "ns/vpc");
        assert_eq!(claims["aud"], "gateway.example.com");
        let issued = claims["iat"].as_i64().unwrap();
        assert!((before..=before + 5).contains(&issued));
        assert_eq!(
            claims["exp"].as_i64().unwrap() - issued,
            LIFETIME.as_secs() as i64
        );
        let nonce = URL_SAFE_NO_PAD
            .decode(claims["nonce"].as_str().unwrap())
            .unwrap();
        assert_eq!(nonce.len(), 16);
    }

    #[test]
    fn every_token_has_a_fresh_nonce() {
        let key = SecretKey::generate();
        let first = sign(&key, "ns/vpc", "gateway.example.com").unwrap();
        let second = sign(&key, "ns/vpc", "gateway.example.com").unwrap();
        let nonce = |token: &str| {
            serde_json::from_slice::<serde_json::Value>(&parts(token).0).unwrap()["nonce"].clone()
        };
        assert_ne!(nonce(&first), nonce(&second));
        assert_ne!(first, second);
    }

    #[test]
    fn strings_are_json_escaped_and_base64url_is_unpadded() {
        // A selector that needs JSON escaping and whose payload length is not
        // a multiple of three, so padding would appear if it were emitted.
        for vpc in ["a\"b\\c/é", "a", "ab", "abc"] {
            let token = sign_at(
                &vector_key(),
                vpc,
                "gateway.example.com",
                VECTOR_ISSUED,
                LIFETIME,
                &vector_nonce(),
            )
            .unwrap();
            assert!(!token.contains('='));
            let claims: serde_json::Value = serde_json::from_slice(&parts(&token).0).unwrap();
            assert_eq!(claims["vpc"], vpc);
        }
    }

    #[test]
    fn audience_is_the_lowercase_hostname_without_port() {
        for (authority, expected) in [
            ("gateway.example.com", "gateway.example.com"),
            ("GATEWAY.Example.COM", "gateway.example.com"),
            ("gateway.example.com:443", "gateway.example.com"),
            ("gateway.example.com:8443", "gateway.example.com"),
            ("127.0.0.1:4433", "127.0.0.1"),
        ] {
            assert_eq!(audience(authority).as_deref(), Ok(expected), "{authority}");
        }
        for authority in [
            "",
            "[::1]:443",
            "user@gateway.example.com",
            "gateway.example.com/path",
            "gateway.example.com?query",
        ] {
            assert_eq!(
                audience(authority),
                Err(KeyTokenError::InvalidAudience),
                "{authority}"
            );
        }
    }

    #[test]
    fn refuses_claims_the_gateway_would_refuse() {
        let key = vector_key();
        let nonce = vector_nonce();
        let sign = |vpc: &str, issued, lifetime, nonce: &[u8]| {
            sign_at(
                &key,
                vpc,
                "gateway.example.com",
                issued,
                Duration::from_secs(lifetime),
                nonce,
            )
        };
        assert_eq!(
            sign("", VECTOR_ISSUED, 120, &nonce),
            Err(KeyTokenError::InvalidVpc)
        );
        assert_eq!(
            sign(&"v".repeat(513), VECTOR_ISSUED, 120, &nonce),
            Err(KeyTokenError::InvalidVpc)
        );
        assert_eq!(
            sign("ns/vpc", VECTOR_ISSUED, 0, &nonce),
            Err(KeyTokenError::InvalidLifetime)
        );
        assert_eq!(
            sign("ns/vpc", VECTOR_ISSUED, 301, &nonce),
            Err(KeyTokenError::InvalidLifetime)
        );
        assert_eq!(
            sign("ns/vpc", 0, 120, &nonce),
            Err(KeyTokenError::InvalidLifetime)
        );
        assert_eq!(
            sign("ns/vpc", VECTOR_ISSUED, 120, &nonce[..15]),
            Err(KeyTokenError::InvalidNonce)
        );
        assert_eq!(
            sign("ns/vpc", VECTOR_ISSUED, 120, &[0; 65]),
            Err(KeyTokenError::InvalidNonce)
        );
        assert!(sign("ns/vpc", VECTOR_ISSUED, 300, &[0; 64]).is_ok());
    }
}
