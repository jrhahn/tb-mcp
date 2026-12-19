//! The real binary: configuration checks, startup and graceful shutdown.
use std::{
    io::{BufRead, BufReader},
    process::{Command, Stdio},
    time::Duration,
};

const KEY: &str = "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc="; // 32 bytes

/// Clean environment, but keep the coverage profile path (so `cargo llvm-cov` sees
/// the binary) and the CA bundle location (Nix build sandbox has no system store).
fn cmd() -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_tb-mcp"));
    c.env_clear();
    for var in ["LLVM_PROFILE_FILE", "SSL_CERT_FILE"] {
        if let Ok(v) = std::env::var(var) {
            c.env(var, v);
        }
    }
    c
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn run(env: &[(&str, &str)]) -> (bool, String) {
    let out = cmd().envs(env.iter().copied()).output().unwrap();
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn refuses_unsafe_or_incomplete_configuration() {
    let ok = [
        ("PUBLIC_URL", "https://mcp.example.com"),
        ("TB_URL", "https://tb.example.com"),
        ("TOKEN_KEYS", KEY),
    ];
    let with = |k: &'static str, v: Option<&'static str>| -> Vec<(&'static str, &'static str)> {
        let mut e: Vec<_> = ok.iter().copied().filter(|(ek, _)| *ek != k).collect();
        if let Some(v) = v {
            e.push((k, v));
        }
        e.push(("RUST_LOG", "warn"));
        e
    };
    for (env, expected) in [
        (with("PUBLIC_URL", None), "PUBLIC_URL is not set"),
        (
            with("PUBLIC_URL", Some("http://mcp.example.com")),
            "PUBLIC_URL must use https",
        ),
        (
            with("PUBLIC_URL", Some("not a url")),
            "PUBLIC_URL is not a URL",
        ),
        (with("TB_URL", None), "TB_URL is not set"),
        (
            with("TB_URL", Some("http://tb.example.com")),
            "TB_URL must use https",
        ),
        (with("TOKEN_KEYS", None), "TOKEN_KEYS is not set"),
        (
            with("TOKEN_KEYS", Some("%%%")),
            "TOKEN_KEYS: invalid base64",
        ),
        (
            with("TOKEN_KEYS", Some("AAAA")),
            "TOKEN_KEYS entries must be 32 bytes",
        ),
    ] {
        let (success, stderr) = run(&env);
        assert!(!success, "{expected}");
        assert!(
            stderr.contains(expected),
            "expected '{expected}', got: {stderr}"
        );
    }
}

#[test]
fn fails_when_port_is_taken() {
    let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let bind = taken.local_addr().unwrap().to_string();
    let (success, stderr) = run(&[
        ("PUBLIC_URL", "http://localhost"),
        ("TB_URL", "http://localhost:1"),
        ("TOKEN_KEYS", KEY),
        ("BIND", &bind),
    ]);
    assert!(!success);
    assert!(stderr.to_lowercase().contains("address"), "{stderr}");
}

#[tokio::test]
async fn starts_serves_and_shuts_down_gracefully() {
    let port = free_port();
    let public = format!("http://localhost:{port}");
    let mut child = cmd()
        .env("PUBLIC_URL", &public)
        .env("TB_URL", "http://127.0.0.1:1/")
        // old key first decrypts nothing here, but the list form must parse
        .env("TOKEN_KEYS", format!("{KEY}, {KEY}"))
        .env("BIND", format!("127.0.0.1:{port}"))
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();

    // Wait for the ready line.
    let stdout = child.stdout.take().unwrap();
    let ready = tokio::task::spawn_blocking(move || {
        BufReader::new(stdout)
            .lines()
            .map_while(Result::ok)
            .any(|l| l.contains("tb-mcp listening"))
    });
    assert!(
        tokio::time::timeout(Duration::from_secs(10), ready)
            .await
            .unwrap()
            .unwrap()
    );

    let http = reqwest::Client::new();
    let meta: serde_json::Value = http
        .get(format!("{public}/.well-known/oauth-authorization-server"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(meta["issuer"], public);
    // Default redirect allowlist = Claude's callback.
    let r = http
        .post(format!("{public}/register"))
        .json(&serde_json::json!({ "redirect_uris": ["https://claude.ai/api/mcp/auth_callback"] }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 201);

    let killed = Command::new("kill")
        .args(["-INT", &child.id().to_string()])
        .status()
        .unwrap();
    assert!(killed.success());
    let status = tokio::task::spawn_blocking(move || child.wait().unwrap())
        .await
        .unwrap();
    assert!(status.success(), "graceful exit, got {status}");
}
