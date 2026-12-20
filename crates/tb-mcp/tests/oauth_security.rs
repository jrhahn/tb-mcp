//! OAuth flow and security properties of the HTTP surface.
mod common;

use common::*;
use serde_json::{Value, json};

// ---------- discovery ----------

#[tokio::test]
async fn unauthenticated_mcp_gets_401_with_resource_metadata() {
    let e = start().await;
    let r = e
        .http
        .post(format!("{}/mcp", e.url))
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 401);
    let h = r.headers()["www-authenticate"].to_str().unwrap();
    assert_eq!(
        h,
        format!(
            "Bearer resource_metadata=\"{}/.well-known/oauth-protected-resource/mcp\"",
            e.url
        )
    );

    let r = e
        .http
        .post(format!("{}/mcp", e.url))
        .bearer_auth("garbage")
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 401);
    assert!(
        r.headers()["www-authenticate"]
            .to_str()
            .unwrap()
            .contains("error=\"invalid_token\"")
    );
}

#[tokio::test]
async fn metadata_documents() {
    let e = start().await;
    for path in [
        "/.well-known/oauth-protected-resource",
        "/.well-known/oauth-protected-resource/mcp",
    ] {
        let pr: Value = e
            .http
            .get(format!("{}{path}", e.url))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(pr["resource"], format!("{}/mcp", e.url));
        assert_eq!(pr["authorization_servers"], json!([e.url]));
    }
    let a: Value = e
        .http
        .get(format!("{}/.well-known/oauth-authorization-server", e.url))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(a["issuer"], e.url);
    assert_eq!(
        a["code_challenge_methods_supported"],
        json!(["S256"]),
        "plain PKCE must not be offered"
    );
    assert_eq!(a["token_endpoint_auth_methods_supported"], json!(["none"]));
    assert_eq!(
        a["grant_types_supported"],
        json!(["authorization_code", "refresh_token"]),
        "no implicit/password grants"
    );
    for k in [
        "authorization_endpoint",
        "token_endpoint",
        "registration_endpoint",
        "revocation_endpoint",
    ] {
        assert!(a[k].as_str().unwrap().starts_with(&e.url), "{k}");
    }
}

// ---------- dynamic client registration ----------

#[tokio::test]
async fn registration_enforces_redirect_allowlist_and_public_clients() {
    let e = start().await;
    let reg = |body: Value| {
        let e = &e;
        async move {
            e.http
                .post(format!("{}/register", e.url))
                .json(&body)
                .send()
                .await
                .unwrap()
        }
    };
    assert_eq!(
        reg(json!({ "redirect_uris": ["https://evil.example/cb"] }))
            .await
            .status(),
        400
    );
    assert_eq!(
        reg(json!({ "redirect_uris": [REDIRECT, "https://evil.example/cb"] }))
            .await
            .status(),
        400,
        "one bad uri spoils all"
    );
    assert_eq!(
        reg(json!({ "redirect_uris": [format!("{REDIRECT}/x")] }))
            .await
            .status(),
        400,
        "no prefix match"
    );
    assert_eq!(reg(json!({ "redirect_uris": [] })).await.status(), 400);
    assert_eq!(
        reg(json!({ "redirect_uris": vec![REDIRECT; 6] }))
            .await
            .status(),
        400
    );
    assert_eq!(
        reg(json!({ "redirect_uris": [REDIRECT], "token_endpoint_auth_method": "client_secret_basic" })).await.status(),
        400
    );
    let r = reg(json!({ "redirect_uris": [REDIRECT], "client_name": "x".repeat(500) })).await;
    assert_eq!(r.status(), 201);
    let b: Value = r.json().await.unwrap();
    assert_eq!(
        b["client_name"].as_str().unwrap().len(),
        80,
        "client name truncated"
    );
    assert!(b.get("client_secret").is_none());
}

// ---------- /authorize ----------

#[tokio::test]
async fn authorize_never_redirects_before_client_and_redirect_are_verified() {
    let e = start().await;
    let cid = e.register().await;
    let (_, ch) = pkce();
    let cases = [
        e.authorize_url("not-a-client", &ch, &[]),
        e.authorize_url(&cid, &ch, &[("redirect_uri", "https://evil.example/cb")]),
        e.authorize_url(&cid, &ch, &[("redirect_uri", "")]),
        // A client_id sealed for another purpose must not count as a client.
        e.authorize_url(
            &e.app.sealer.seal(
                "access",
                &json!({ "name": "x", "redirect_uris": [REDIRECT] }),
            ),
            &ch,
            &[],
        ),
    ];
    for url in cases {
        let r = e.http.get(&url).send().await.unwrap();
        assert_eq!(r.status(), 400, "{url}");
        assert!(
            r.headers().get("location").is_none(),
            "must not redirect: {url}"
        );
    }
}

#[tokio::test]
async fn authorize_rejects_bad_parameters_with_redirect_error() {
    let e = start().await;
    let cid = e.register().await;
    let (_, ch) = pkce();
    let cases = [
        (
            vec![("response_type", "token")],
            "unsupported_response_type",
        ),
        (vec![("code_challenge_method", "plain")], "invalid_request"),
        (vec![("code_challenge_method", "")], "invalid_request"),
        (vec![("code_challenge", "")], "invalid_request"),
        (vec![("code_challenge", "short")], "invalid_request"),
        (
            vec![("resource", "https://other.example/mcp")],
            "invalid_target",
        ),
    ];
    for (extra, err) in cases {
        let r = e
            .http
            .get(e.authorize_url(&cid, &ch, &extra))
            .send()
            .await
            .unwrap();
        assert!(r.status().is_redirection(), "{extra:?}");
        let q = query_of(r.headers()["location"].to_str().unwrap());
        assert_eq!(q["error"], err, "{extra:?}");
        assert_eq!(q["state"], "st-1");
        assert_eq!(q["iss"], e.url);
    }
}

#[tokio::test]
async fn consent_page_is_hardened_and_escapes_client_name() {
    let e = start().await;
    let r = e
        .http
        .post(format!("{}/register", e.url))
        .json(
            &json!({ "redirect_uris": [REDIRECT], "client_name": "<script>alert(1)</script>\"'" }),
        )
        .send()
        .await
        .unwrap();
    let cid = r.json::<Value>().await.unwrap()["client_id"]
        .as_str()
        .unwrap()
        .to_string();
    let (_, ch) = pkce();
    let r = e
        .http
        .get(e.authorize_url(&cid, &ch, &[]))
        .send()
        .await
        .unwrap();
    let h = r.headers().clone();
    let html = r.text().await.unwrap();
    assert!(
        !html.contains("<script>alert"),
        "client name must be escaped"
    );
    assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;&quot;&#39;"));
    assert!(
        html.contains("client.example"),
        "user sees where they will be sent"
    );

    let csp = h["content-security-policy"].to_str().unwrap();
    for d in [
        "default-src 'none'",
        "frame-ancestors 'none'",
        "base-uri 'none'",
        "form-action 'self' https://client.example",
    ] {
        assert!(csp.contains(d), "CSP missing {d}: {csp}");
    }
    assert!(!csp.contains("script-src"), "no scripts allowed at all");
    assert_eq!(h["x-frame-options"], "DENY");
    assert_eq!(h["cache-control"], "no-store");
    assert_eq!(h["referrer-policy"], "no-referrer");
    let cookie = h["set-cookie"].to_str().unwrap();
    for attr in [
        "__Host-tbmcp_csrf=",
        "Secure",
        "HttpOnly",
        "SameSite=Strict",
        "Path=/",
    ] {
        assert!(cookie.contains(attr), "cookie missing {attr}: {cookie}");
    }
    assert!(
        !cookie.contains("Domain="),
        "__Host- cookies must not set Domain"
    );
}

#[tokio::test]
async fn login_form_requires_matching_csrf_cookie() {
    let e = start().await;
    let l = e.begin().await;
    let approve = [("api_key", TENANT_KEY), ("action", "approve")];
    for cookie in [None, Some("wrong"), Some("")] {
        let r = e.submit(&l, cookie, &approve).await;
        assert_eq!(r.status(), 400, "cookie {cookie:?}");
        assert!(r.headers().get("location").is_none());
    }
    // Cookie from a different login attempt does not fit this form.
    let other = e.begin().await;
    assert_eq!(
        e.submit(&l, Some(&other.csrf), &approve).await.status(),
        400
    );
    assert!(
        e.mock
            .lock()
            .unwrap()
            .requests("GET", "/api/auth/user")
            .is_empty(),
        "no key check before CSRF passes"
    );
}

#[tokio::test]
async fn login_form_rejects_expired_or_tampered_form() {
    let e = start().await;
    let approve = [("api_key", TENANT_KEY), ("action", "approve")];

    // Only the expiry changes; the CSRF value inside still matches the cookie.
    let mut expired = e.begin().await;
    expired.sealed_form = e.reseal("authz", &expired.sealed_form, |v| {
        v["exp"] = json!(now() - 1)
    });
    let c = expired.csrf.clone();
    assert_eq!(e.submit(&expired, Some(&c), &approve).await.status(), 400);

    // Attacker swaps the redirect target inside the form: seal breaks.
    let mut tampered = e.begin().await;
    tampered.sealed_form.replace_range(10..12, "AA");
    let c = tampered.csrf.clone();
    assert_eq!(e.submit(&tampered, Some(&c), &approve).await.status(), 400);
}

#[tokio::test]
async fn deny_redirects_with_access_denied_and_creates_no_grant() {
    let e = start().await;
    let l = e.begin().await;
    let r = e.submit(&l, Some(&l.csrf), &[("action", "deny")]).await;
    let q = query_of(r.headers()["location"].to_str().unwrap());
    assert_eq!(q["error"], "access_denied");
    assert_eq!(q["state"], "st-1");
    assert!(!q.contains_key("code"));
}

#[tokio::test]
async fn invalid_api_keys_are_rejected_without_issuing_a_code() {
    let e = start().await;
    let l = e.begin().await;
    for key in [
        "wrong-key",
        "",
        "   ",
        &"k".repeat(513),
        "a\nb",
        "a\rX-Injected: 1",
    ] {
        let r = e
            .submit(
                &l,
                Some(&l.csrf),
                &[("api_key", key), ("action", "approve")],
            )
            .await;
        assert_eq!(r.status(), 200, "key {key:?} should re-show the form");
        assert!(r.headers().get("location").is_none());
        let html = r.text().await.unwrap();
        assert!(html.contains("class=err"), "error shown for {key:?}");
        if key.trim().len() >= 3 {
            assert!(
                !html.contains(key.trim()),
                "entered key must not be echoed back"
            );
        }
    }
    // Only the syntactically valid wrong key reached ThingsBoard.
    let checks = e.mock.lock().unwrap().requests("GET", "/api/auth/user");
    assert_eq!(checks.len(), 1);
    assert_eq!(checks[0].auth.as_deref(), Some("ApiKey wrong-key"));
}

#[tokio::test]
async fn thingsboard_redirects_are_not_followed_so_keys_cannot_leak() {
    let e = start().await;
    let l = e.begin().await;
    let r = e
        .submit(
            &l,
            Some(&l.csrf),
            &[("api_key", REDIRECT_KEY), ("action", "approve")],
        )
        .await;
    assert_eq!(r.status(), 200, "treated as rejected key");
    assert!(r.headers().get("location").is_none());
    assert_eq!(
        e.mock.lock().unwrap().evil_hits,
        0,
        "redirect target must never be contacted"
    );
}

#[tokio::test]
async fn successful_login_redirects_with_code_state_and_iss() {
    let e = start().await;
    let l = e.begin().await;
    let r = e
        .submit(
            &l,
            Some(&l.csrf),
            &[("api_key", TENANT_KEY), ("action", "approve")],
        )
        .await;
    assert_eq!(r.status(), 303);
    assert_eq!(r.headers()["cache-control"], "no-store");
    let loc = r.headers()["location"].to_str().unwrap();
    assert!(loc.starts_with(REDIRECT));
    let q = query_of(loc);
    assert_eq!(q["state"], "st-1");
    assert_eq!(q["iss"], e.url);
    assert!(!q["code"].contains(TENANT_KEY), "code is opaque");
}

// ---------- /token ----------

#[tokio::test]
async fn code_exchange_checks_pkce_redirect_client_and_expiry() {
    let e = start().await;
    let l = e.begin().await;
    let code = e.approve(&l, TENANT_KEY, false).await;
    let base = |k: &'static str, v: String| {
        let mut f = vec![
            ("grant_type", "authorization_code".to_string()),
            ("code", code.clone()),
            ("redirect_uri", REDIRECT.to_string()),
            ("client_id", l.client_id.clone()),
            ("code_verifier", l.verifier.clone()),
        ];
        f.retain(|(fk, _)| *fk != k);
        f.push((k, v));
        f
    };
    let other_client = e.register().await;
    let bad = [
        base("code_verifier", "x".repeat(64)),
        base("code_verifier", String::new()),
        base("code_verifier", l.challenge.clone()),
        base("redirect_uri", "https://client.example/other".into()),
        base("client_id", other_client),
        base("resource", "https://other.example/mcp".into()),
        base(
            "code",
            e.reseal("code", &code, |v| v["exp"] = json!(now() - 1)),
        ),
    ];
    for form in bad {
        let f: Vec<(&str, &str)> = form.iter().map(|(k, v)| (*k, v.as_str())).collect();
        let (s, b) = e.token(&f).await;
        assert_eq!(s, 400, "{:?}", form.last());
        assert!(
            b["error"] == "invalid_grant" || b["error"] == "invalid_target",
            "{b}"
        );
    }
    // Failed attempts did not burn the code; the correct exchange still works once.
    let (s, t) = e.exchange(&l, &code).await;
    assert_eq!(s, 200, "{t}");
    assert_eq!(t["token_type"], "Bearer");
    assert_eq!(t["scope"], "tb:read");
    assert_eq!(t["expires_in"], 1800);
    assert!(
        !t.to_string().contains(TENANT_KEY),
        "key never visible in tokens"
    );
}

#[tokio::test]
async fn code_replay_revokes_everything_issued_from_it() {
    let e = start().await;
    let l = e.begin().await;
    let code = e.approve(&l, TENANT_KEY, false).await;
    let (_, t) = e.exchange(&l, &code).await;
    let at = t["access_token"].as_str().unwrap();
    assert_eq!(e.rpc(Some(at), "tools/list", json!({})).await.0, 200);
    assert_eq!(e.exchange(&l, &code).await.0, 400);
    assert_eq!(
        e.rpc(Some(at), "tools/list", json!({})).await.0,
        401,
        "replay revokes the grant"
    );
}

#[tokio::test]
async fn refresh_rotation_with_reuse_detection() {
    let e = start().await;
    let t = e.login(TENANT_KEY, false).await;
    let refresh = |rt: &str, cid: &str| {
        let (rt, cid) = (rt.to_string(), cid.to_string());
        let e = &e;
        async move {
            e.token(&[
                ("grant_type", "refresh_token"),
                ("refresh_token", &rt),
                ("client_id", &cid),
            ])
            .await
        }
    };
    // Wrong client cannot use the refresh token (and does not burn it).
    assert_eq!(refresh(&t.refresh, "someone-else").await.0, 400);
    let (s, t2) = refresh(&t.refresh, &t.client_id).await;
    assert_eq!(s, 200);
    let (rt2, at2) = (
        t2["refresh_token"].as_str().unwrap(),
        t2["access_token"].as_str().unwrap(),
    );
    assert_ne!(rt2, t.refresh);
    assert_eq!(e.rpc(Some(at2), "tools/list", json!({})).await.0, 200);
    // Old refresh token again = theft signal: whole grant dies, including fresh tokens.
    assert_eq!(refresh(&t.refresh, &t.client_id).await.0, 400);
    assert_eq!(e.rpc(Some(at2), "tools/list", json!({})).await.0, 401);
    assert_eq!(refresh(rt2, &t.client_id).await.0, 400);
}

#[tokio::test]
async fn unsupported_grant_types_are_rejected() {
    let e = start().await;
    for gt in ["password", "client_credentials", "implicit", ""] {
        let (s, b) = e
            .token(&[("grant_type", gt), ("username", "a"), ("password", "b")])
            .await;
        assert_eq!(s, 400, "{gt}");
        assert_eq!(b["error"], "unsupported_grant_type");
    }
}

// ---------- token handling at /mcp ----------

#[tokio::test]
async fn bearer_token_validation() {
    let e = start().await;
    let t = e.login(TENANT_KEY, true).await;
    assert_eq!(e.rpc(Some(&t.access), "tools/list", json!({})).await.0, 200);

    let other_server = tb_oauth::Sealer::new(&[vec![9; 32]]).unwrap();
    let claims: Value = e.app.sealer.open("access", &t.access).unwrap();
    let mut flipped = t.access.clone();
    let last = flipped.pop().unwrap();
    flipped.push(if last == 'A' { 'B' } else { 'A' });

    let cases = [
        (
            "expired",
            e.reseal("access", &t.access, |v| v["exp"] = json!(now() - 1)),
        ),
        (
            "other audience",
            e.reseal("access", &t.access, |v| {
                v["aud"] = json!("https://other.example/mcp")
            }),
        ),
        (
            "unknown grant",
            e.reseal("access", &t.access, |v| {
                v["grant"] = json!(uuid::Uuid::new_v4())
            }),
        ),
        ("refresh token as bearer", t.refresh.clone()),
        (
            "sealed by another server",
            other_server.seal("access", &claims),
        ),
        ("bit flip", flipped),
        ("oversized", "A".repeat(10_000)),
    ];
    for (name, tok) in cases {
        assert_eq!(
            e.rpc(Some(&tok), "tools/list", json!({})).await.0,
            401,
            "{name}"
        );
    }
    // Lowercase scheme / token in query string are not accepted.
    let r = e
        .http
        .post(format!("{}/mcp?access_token={}", e.url, t.access))
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 401);
}

#[tokio::test]
async fn access_token_is_not_accepted_as_refresh_token_or_code() {
    let e = start().await;
    let t = e.login(TENANT_KEY, false).await;
    let (s, _) = e
        .token(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", &t.access),
            ("client_id", &t.client_id),
        ])
        .await;
    assert_eq!(s, 400);
    let (s, _) = e
        .token(&[
            ("grant_type", "authorization_code"),
            ("code", &t.access),
            ("redirect_uri", REDIRECT),
            ("client_id", &t.client_id),
            ("code_verifier", &"x".repeat(50)),
        ])
        .await;
    assert_eq!(s, 400);
}

#[tokio::test]
async fn revocation_kills_access_and_refresh() {
    let e = start().await;
    let t = e.login(TENANT_KEY, false).await;
    let r = e
        .http
        .post(format!("{}/revoke", e.url))
        .form(&[("token", &t.refresh)])
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(e.rpc(Some(&t.access), "tools/list", json!({})).await.0, 401);
    let (s, _) = e
        .token(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", &t.refresh),
            ("client_id", &t.client_id),
        ])
        .await;
    assert_eq!(s, 400);
    // Unknown tokens: still 200 (RFC 7009), no information leak.
    let r = e
        .http
        .post(format!("{}/revoke", e.url))
        .form(&[("token", "nope")])
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
}

#[tokio::test]
async fn foreign_host_header_is_rejected_even_with_valid_token() {
    let e = start().await;
    let t = e.login(TENANT_KEY, false).await;
    let r = e
        .http
        .post(format!("{}/mcp", e.url))
        .header("host", "evil.example")
        .header("accept", "application/json, text/event-stream")
        .bearer_auth(&t.access)
        .json(&json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }))
        .send()
        .await
        .unwrap();
    assert!(
        r.status().is_client_error(),
        "DNS rebinding guard: {}",
        r.status()
    );
}

#[tokio::test]
async fn oversized_mcp_body_is_rejected() {
    let e = start().await;
    let t = e.login(TENANT_KEY, true).await;
    let big = "x".repeat(3 << 20);
    let (s, _) = e
        .rpc(Some(&t.access), "tools/call", json!({ "name": "save_dashboard", "arguments": { "title": "t", "configuration": { "a": big } } }))
        .await;
    assert_eq!(s, 413);
    assert!(e.mock.lock().unwrap().requests("POST", "/api").is_empty());
}

#[tokio::test]
async fn users_are_isolated_by_their_own_keys() {
    let e = start().await;
    let admin = e.login(TENANT_KEY, false).await;
    let user = e.login(CUSTOMER_KEY, false).await;
    let (_, _, a) = e.call(&admin.access, "whoami", json!({})).await;
    let (_, _, u) = e.call(&user.access, "whoami", json!({})).await;
    assert_eq!(a["authority"], "TENANT_ADMIN");
    assert_eq!(u["authority"], "CUSTOMER_USER");
    let auths: Vec<_> = e
        .mock
        .lock()
        .unwrap()
        .requests("GET", "/api/auth/user")
        .into_iter()
        .map(|r| r.auth.unwrap())
        .collect();
    // two logins + two whoami calls, each with its own key
    assert_eq!(
        auths
            .iter()
            .filter(|a| *a == &format!("ApiKey {TENANT_KEY}"))
            .count(),
        2
    );
    assert_eq!(
        auths
            .iter()
            .filter(|a| *a == &format!("ApiKey {CUSTOMER_KEY}"))
            .count(),
        2
    );
}

#[tokio::test]
async fn overlong_state_is_rejected() {
    let e = start().await;
    let cid = e.register().await;
    let (_, ch) = pkce();
    let state = "s".repeat(1025);
    let r = e
        .http
        .get(e.authorize_url(&cid, &ch, &[("state", &state)]))
        .send()
        .await
        .unwrap();
    let q = query_of(r.headers()["location"].to_str().unwrap());
    assert_eq!(q["error"], "invalid_request");
}

#[tokio::test]
async fn full_grant_table_shows_capacity_page() {
    let e = start().await;
    let l = e.begin().await;
    e.app.grants.fill_for_test();
    let r = e
        .submit(
            &l,
            Some(&l.csrf),
            &[("api_key", TENANT_KEY), ("action", "approve")],
        )
        .await;
    assert_eq!(r.status(), 400);
    assert!(r.text().await.unwrap().contains("capacity"));
}

#[test]
fn app_rejects_bad_configuration() {
    assert!(
        tb_oauth::App::new(
            "http://localhost".into(),
            "http://tb".into(),
            &[vec![0; 31]],
            vec![]
        )
        .is_err()
    );
    assert!(
        tb_oauth::App::new(
            "not a url".into(),
            "http://tb".into(),
            &[vec![0; 32]],
            vec![]
        )
        .is_err()
    );
}

#[tokio::test]
async fn login_without_state_works_and_errors_omit_state() {
    let e = start().await;
    let cid = e.register().await;
    let (verifier, ch) = pkce();
    let url = e.authorize_url(&cid, &ch, &[("state", "")]);
    let r = e.http.get(&url).send().await.unwrap();
    let cookie = r.headers()["set-cookie"]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .split('=')
        .nth(1)
        .unwrap()
        .to_string();
    let html = r.text().await.unwrap();
    let sealed = html
        .split("name=req value=\"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap()
        .to_string();
    let l = Login {
        client_id: cid.clone(),
        verifier,
        challenge: ch.clone(),
        csrf: cookie.clone(),
        sealed_form: sealed,
        consent_html: html,
    };
    let r = e
        .submit(
            &l,
            Some(&cookie),
            &[("api_key", TENANT_KEY), ("action", "approve")],
        )
        .await;
    let q = query_of(r.headers()["location"].to_str().unwrap());
    assert!(q.contains_key("code") && !q.contains_key("state"));
    let r = e
        .http
        .get(e.authorize_url(&cid, &ch, &[("state", ""), ("response_type", "token")]))
        .send()
        .await
        .unwrap();
    let q = query_of(r.headers()["location"].to_str().unwrap());
    assert_eq!(q["error"], "unsupported_response_type");
    assert!(!q.contains_key("state"));
}

#[tokio::test]
async fn logs_never_contain_api_keys_or_tokens() {
    let e = start().await;
    let t = e.login(TENANT_KEY, true).await;
    // exercise logging paths: tool writes, refresh reuse, revocation, rejected login
    e.call(
        &t.access,
        "save_dashboard",
        json!({ "title": "x", "configuration": {} }),
    )
    .await;
    let (_, t2) = e
        .token(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", &t.refresh),
            ("client_id", &t.client_id),
        ])
        .await;
    e.token(&[
        ("grant_type", "refresh_token"),
        ("refresh_token", &t.refresh),
        ("client_id", &t.client_id),
    ])
    .await;
    let l = e.begin().await;
    e.submit(
        &l,
        Some(&l.csrf),
        &[("api_key", "wrong-secret-key"), ("action", "approve")],
    )
    .await;
    let logs = logs();
    assert!(
        logs.contains("grant created")
            && logs.contains("refresh token reuse")
            && logs.contains("dashboard saved"),
        "{logs}"
    );
    let secrets = [
        TENANT_KEY,
        "wrong-secret-key",
        &t.access,
        &t.refresh,
        t2["access_token"].as_str().unwrap(),
        &l.csrf,
    ];
    for (i, secret) in secrets.iter().enumerate() {
        assert!(!logs.contains(secret), "secret #{i} leaked into logs");
    }
}

// ---------- native clients (Claude Code, Codex): loopback redirects, RFC 8252 ----------

async fn register_status(e: &Env, uris: &[&str]) -> (u16, Value) {
    let r = e
        .http
        .post(format!("{}/register", e.url))
        .json(&json!({ "redirect_uris": uris }))
        .send()
        .await
        .unwrap();
    (r.status().as_u16(), r.json().await.unwrap_or(Value::Null))
}

#[tokio::test]
async fn loopback_redirect_with_any_port_completes_login() {
    let e = start().await;
    // Not in REDIRECT_URIS: accepted because it is loopback.
    let (s, b) = register_status(&e, &["http://127.0.0.1:1111/callback"]).await;
    assert_eq!(s, 201);
    let cid = b["client_id"].as_str().unwrap().to_string();

    // The client listens on another port at login time.
    let actual = "http://127.0.0.1:2222/callback";
    let l = e.begin_with(cid, &[("redirect_uri", actual)]).await;
    let r = e
        .submit(
            &l,
            Some(&l.csrf),
            &[("api_key", TENANT_KEY), ("action", "approve")],
        )
        .await;
    let location = r.headers()["location"].to_str().unwrap();
    assert!(location.starts_with(&format!("{actual}?")), "{location}");
    let code = query_of(location)["code"].clone();

    let (s, t) = e
        .token(&[
            ("grant_type", "authorization_code"),
            ("code", &code),
            ("redirect_uri", actual),
            ("client_id", &l.client_id),
            ("code_verifier", &l.verifier),
        ])
        .await;
    assert_eq!(s, 200, "{t}");
    assert!(t["access_token"].is_string());

    // IPv6 and localhost work too.
    for uri in [
        "http://[::1]:5/cb",
        "http://localhost:5/cb",
        "http://localhost/cb",
    ] {
        assert_eq!(register_status(&e, &[uri]).await.0, 201, "{uri}");
    }
}

#[tokio::test]
async fn loopback_rule_is_strict() {
    let e = start().await;
    for uri in [
        "https://localhost:5/cb",           // only http is loopback-exempt
        "http://127.0.0.2:5/cb",            // only 127.0.0.1
        "http://localhost.evil.example/cb", // not loopback
        "http://evil.example/cb",
        "http://user@localhost:5/cb", // userinfo
        "http://localhost:5/cb#frag", // fragment
        "http://LOCALHOST:5/cb",      // not canonical
        "http://localhost:5/a/../cb", // not canonical
        "http://0x7f000001:5/cb",     // not canonical
        "not a url",
    ] {
        assert_eq!(register_status(&e, &[uri]).await.0, 400, "{uri}");
    }

    // Port is free, everything else must match the registration.
    let (_, b) = register_status(&e, &["http://127.0.0.1:1111/callback"]).await;
    let cid = b["client_id"].as_str().unwrap();
    let (_, ch) = pkce();
    for uri in [
        "http://127.0.0.1:2222/other",        // path
        "http://localhost:2222/callback",     // host
        "http://127.0.0.1:2222/callback?x=1", // query
        "http://127.0.0.1:2222/callback#x",   // fragment
        "https://client.example/cb",          // allowlisted, but not registered
    ] {
        let r = e
            .http
            .get(e.authorize_url(cid, &ch, &[("redirect_uri", uri)]))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 400, "{uri}");
        assert!(r.headers().get("location").is_none(), "{uri}");
    }
}
