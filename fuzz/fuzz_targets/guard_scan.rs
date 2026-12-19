//! The tripwire scans arbitrary LLM-written JSON and code. Properties: it never
//! panics, and a forbidden pattern stays detected wherever it is embedded.
#![no_main]
use libfuzzer_sys::fuzz_target;
use serde_json::{Value, json};
use tb_guard::scan;

fuzz_target!(|data: &[u8]| {
    if let Ok(v) = serde_json::from_slice::<Value>(data) {
        scan(&v);
    }
    let text = String::from_utf8_lossy(data);
    scan(&Value::String(text.to_string()));
    let embedded = format!("{text}\n;localStorage.x;\n{text}");
    assert!(!scan(&json!({ "settings": { "markdownTextFunction": embedded } })).is_empty());
});
