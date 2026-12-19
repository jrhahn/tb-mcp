//! Tripwire against every ThingsBoard system widget (false-positive regression).
//! Needs a ThingsBoard checkout; CI fetches a pinned commit:
//!   TB_WIDGET_TYPES_DIR=<tb>/application/src/main/data/json/system/widget_types \
//!   cargo test --test guard_corpus -- --include-ignored
use serde_json::Value;
use std::collections::BTreeSet;

/// defaultConfigs the tripwire blocks on purpose or accepts as false positive.
/// Anything else showing up here means the tripwire got broader: review before extending.
const EXPECTED_BLOCKED: &[&str] = &[
    // `$injector` in row-action dialogs gives access to AuthService: blocked by design.
    "entity_admin_widgets.asset_admin_table",
    "entity_admin_widgets.device_admin_table",
    // the word "fetch" in a code comment: accepted false positive.
    "cards.entities_hierarchy",
];

#[test]
#[ignore = "needs TB_WIDGET_TYPES_DIR"]
fn system_widget_default_configs_pass_the_tripwire() {
    let dir = std::env::var("TB_WIDGET_TYPES_DIR").expect("TB_WIDGET_TYPES_DIR");
    let mut blocked = BTreeSet::new();
    let mut n = 0;
    for entry in std::fs::read_dir(dir).unwrap() {
        let w: Value =
            serde_json::from_str(&std::fs::read_to_string(entry.unwrap().path()).unwrap()).unwrap();
        let cfg: Value = w["descriptor"]["defaultConfig"]
            .as_str()
            .and_then(|s| serde_json::from_str(s).ok())
            .unwrap_or(Value::Null);
        n += 1;
        if !tb_mcp::guard::scan(&cfg).is_empty() {
            blocked.insert(w["fqn"].as_str().unwrap_or_default().to_string());
        }
    }
    assert!(n > 400, "expected the full widget catalog, found {n}");
    let expected: BTreeSet<String> = EXPECTED_BLOCKED.iter().map(|s| s.to_string()).collect();
    assert_eq!(blocked, expected);
}
