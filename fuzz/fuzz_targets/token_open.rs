//! Bearer tokens, codes and client_ids come straight from the internet.
//! Properties: opening never panics, arbitrary input never opens (no forgery),
//! sealed JSON roundtrips, and any single-byte change makes the token invalid.
#![no_main]
use libfuzzer_sys::fuzz_target;
use serde_json::Value;
use std::sync::LazyLock;
use tb_oauth::Sealer;

static SEALER: LazyLock<Sealer> = LazyLock::new(|| Sealer::new(&[vec![7; 32]]).unwrap());

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    assert!(SEALER.open::<Value>("access", &text).is_none());

    let Ok(claims) = serde_json::from_slice::<Value>(data) else {
        return;
    };
    let token = SEALER.seal("access", &claims);
    // Compare through the same JSON text the token carries: serde_json's default
    // float parsing is not bit-exact, which is irrelevant for our integer/string claims.
    let expected: Value = serde_json::from_str(&claims.to_string()).unwrap();
    if token.len() > 8192 {
        // Oversized tokens are refused before decryption (DoS guard).
        assert!(SEALER.open::<Value>("access", &token).is_none());
        return;
    }
    assert_eq!(SEALER.open::<Value>("access", &token), Some(expected));
    assert!(SEALER.open::<Value>("refresh", &token).is_none());

    let mut bytes = token.into_bytes();
    let i = data.len() % bytes.len();
    bytes[i] = if bytes[i] == b'A' { b'B' } else { b'A' };
    let tampered = String::from_utf8(bytes).unwrap();
    assert!(SEALER.open::<Value>("access", &tampered).is_none());
});
