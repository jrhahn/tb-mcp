//! Test harness: an in-process ThingsBoard mock plus a tb-mcp server, and helpers
//! that walk the real OAuth flow and call MCP tools over HTTP.
#![allow(dead_code)]

use axum::{
    Router,
    body::Bytes,
    extract::State,
    http::{HeaderMap, Method, StatusCode, Uri},
    response::{IntoResponse, Response},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use reqwest::redirect::Policy;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, Mutex},
};
use tb_oauth::App;
use tokio_util::sync::CancellationToken;

pub const REDIRECT: &str = "https://client.example/cb";
pub const TENANT_KEY: &str = "tenant-key";
pub const CUSTOMER_KEY: &str = "customer-key";
/// Mock answers this key's /api/auth/user with a redirect to `evil`.
pub const REDIRECT_KEY: &str = "redirect-key";
pub const TENANT_ID: &str = "11111111-1111-1111-1111-111111111111";
pub const CUSTOMER_ID: &str = "66666666-6666-6666-6666-666666666666";
pub const DEVICE_ID: &str = "22222222-2222-2222-2222-222222222222";
const NULL_UUID: &str = "13814000-1dd2-11b2-8080-808080808080";

#[derive(Debug, Clone)]
pub struct Rec {
    pub method: String,
    pub path: String,
    pub query: String,
    pub auth: Option<String>,
    pub body: Value,
}

#[derive(Default)]
pub struct Mock {
    pub reqs: Vec<Rec>,
    pub groups: HashMap<String, Value>,
    pub members: HashSet<(String, String)>,
    pub dashboards: HashMap<String, Value>,
    pub widget_types: HashMap<String, Value>,
    pub bundles: Vec<Value>,
    pub bundle_fqns: HashMap<String, Vec<String>>,
    pub evil_hits: usize,
    /// Every request after this is set answers 500 (ThingsBoard outage).
    pub fail_all: bool,
    /// Requests whose "METHOD /path" contains one of these answer 500.
    pub fail_on: Vec<&'static str>,
    /// Created groups and bundles come back without an id (malformed answer).
    pub no_ids: bool,
    next: u32,
}

impl Mock {
    fn id(&mut self) -> String {
        self.next += 1;
        format!("aaaaaaaa-0000-0000-0000-{:012}", self.next)
    }
    pub fn requests(&self, method: &str, path_prefix: &str) -> Vec<Rec> {
        self.reqs
            .iter()
            .filter(|r| r.method == method && r.path.starts_with(path_prefix))
            .cloned()
            .collect()
    }
    /// Seed a widget type in a bundle (or none).
    pub fn seed_widget(&mut self, fqn: &str, bundle: Option<&str>) -> String {
        let id = self.id();
        self.widget_types.insert(
            id.clone(),
            json!({ "id": { "id": id }, "fqn": fqn, "name": fqn, "descriptor": { "type": "latest" } }),
        );
        if let Some(b) = bundle {
            self.bundle_fqns
                .entry(b.to_string())
                .or_default()
                .push(fqn.to_string());
        }
        id
    }
    pub fn seed_bundle(&mut self, title: &str) -> String {
        let id = self.id();
        self.bundles
            .push(json!({ "id": { "id": id }, "title": title }));
        id
    }
    pub fn seed_dashboard(&mut self, in_group: Option<&str>) -> String {
        let id = self.id();
        self.dashboards.insert(
            id.clone(),
            json!({ "id": { "id": id }, "title": "existing", "configuration": {}, "version": 7 }),
        );
        if let Some(g) = in_group {
            self.members.insert((g.to_string(), id.clone()));
        }
        id
    }
}

type Shared = Arc<Mutex<Mock>>;

fn j(code: StatusCode, v: Value) -> Response {
    (code, axum::Json(v)).into_response()
}

fn page(items: Vec<Value>) -> Value {
    json!({ "data": items, "totalPages": 1, "totalElements": items.len(), "hasNext": false })
}

async fn handle(
    State((m, evil)): State<(Shared, String)>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let auth = headers
        .get("x-authorization")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let body: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    // ThingsBoard (Spring) percent-decodes path variables.
    let path = uri.path().replace("%20", " ");
    let query: HashMap<String, String> = uri.query().map(url_decode_pairs).unwrap_or_default();
    let mut s = m.lock().unwrap();
    s.reqs.push(Rec {
        method: method.to_string(),
        path: path.clone(),
        query: uri.query().unwrap_or_default().to_string(),
        auth: auth.clone(),
        body: body.clone(),
    });

    let user = match auth.as_deref() {
        Some(a) if a == format!("ApiKey {TENANT_KEY}") => json!({
            "email": "admin@tenant.example", "authority": "TENANT_ADMIN",
            "tenantId": { "id": TENANT_ID }, "customerId": { "id": NULL_UUID } }),
        Some(a) if a == format!("ApiKey {CUSTOMER_KEY}") => json!({
            "email": "user@customer.example", "authority": "CUSTOMER_USER",
            "tenantId": { "id": TENANT_ID }, "customerId": { "id": CUSTOMER_ID } }),
        Some(a) if a == format!("ApiKey {REDIRECT_KEY}") => {
            return (StatusCode::FOUND, [("location", format!("{evil}/steal"))]).into_response();
        }
        _ => {
            return j(
                StatusCode::UNAUTHORIZED,
                json!({ "message": "Authentication failed", "status": 401 }),
            );
        }
    };
    let line = format!("{method} {path}");
    if s.fail_all || s.fail_on.iter().any(|f| line.contains(f)) {
        return j(
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({ "message": "database down" }),
        );
    }
    let customer = user["authority"] == "CUSTOMER_USER";
    let seg: Vec<&str> = path.trim_start_matches('/').split('/').collect();
    let m = method.as_str();

    match (m, seg.as_slice()) {
        ("GET", ["api", "auth", "user"]) => j(StatusCode::OK, user),
        ("GET", ["api", "user", "devices"]) => j(
            StatusCode::OK,
            page(vec![
                json!({ "id": { "entityType": "DEVICE", "id": DEVICE_ID }, "name": "Sensor 1", "type": "thermo",
                "label": "Hall", "additionalInfo": { "secret": "x" }, "deviceData": { "big": "y" } }),
            ]),
        ),
        ("GET", ["api", "user", "assets"]) => j(
            StatusCode::OK,
            page(vec![
                json!({ "id": { "id": "77777777-7777-7777-7777-777777777777" }, "name": "Building", "type": "building" }),
            ]),
        ),
        ("GET", ["api", "plugins", "telemetry", _, _, "keys", "timeseries"]) => {
            j(StatusCode::OK, json!(["temperature", "humidity"]))
        }
        ("GET", ["api", "plugins", "telemetry", _, _, "keys", "attributes"]) => {
            j(StatusCode::OK, json!(["active"]))
        }
        ("GET", ["api", "plugins", "telemetry", _, id, "values", "timeseries"]) => {
            if *id != DEVICE_ID {
                return j(
                    StatusCode::NOT_FOUND,
                    json!({ "message": "Requested item wasn't found!" }),
                );
            }
            j(
                StatusCode::OK,
                json!({ "temperature": [{ "ts": 1, "value": 21.5 }] }),
            )
        }
        (
            "GET",
            [
                "api",
                "plugins",
                "telemetry",
                _,
                _,
                "values",
                "attributes",
                ..,
            ],
        ) => j(StatusCode::OK, json!([{ "key": "active", "value": true }])),
        ("GET", ["api", "user", "dashboards"]) => j(
            StatusCode::OK,
            page(vec![
                json!({ "id": { "id": "88888888-8888-8888-8888-888888888888" }, "title": "Main", "createdTime": 1, "image": "data:image/png;base64,AAAA" }),
            ]),
        ),
        ("GET", ["api", "dashboard", id]) => match s.dashboards.get(*id) {
            Some(d) => j(StatusCode::OK, d.clone()),
            None => j(
                StatusCode::NOT_FOUND,
                json!({ "message": "Requested item wasn't found!" }),
            ),
        },
        ("POST", ["api", "dashboard"]) => {
            let id = match body
                .get("id")
                .and_then(|i| i.get("id"))
                .and_then(Value::as_str)
            {
                Some(id) => {
                    let stored = s.dashboards.get(id).cloned().unwrap_or(Value::Null);
                    if stored["version"] != body["version"] {
                        return j(
                            StatusCode::CONFLICT,
                            json!({ "message": "version conflict" }),
                        );
                    }
                    id.to_string()
                }
                None => s.id(),
            };
            let version = body["version"].as_i64().unwrap_or(0) + 1;
            let mut d = body.clone();
            d["id"] = json!({ "id": id });
            d["version"] = json!(version);
            s.dashboards.insert(id.clone(), d.clone());
            if let Some(g) = query.get("entityGroupId") {
                s.members.insert((g.clone(), id));
            }
            j(StatusCode::OK, d)
        }
        ("GET", ["api", "entityGroup", ot, oid, gt, name]) => {
            match s.groups.get(&format!("{ot}/{oid}/{gt}/{name}")) {
                Some(g) => j(StatusCode::OK, g.clone()),
                None => j(StatusCode::NOT_FOUND, json!({ "message": "not found" })),
            }
        }
        ("POST", ["api", "entityGroup"]) => {
            let id = s.id();
            let mut g = body.clone();
            if !s.no_ids {
                g["id"] = json!({ "id": id });
            }
            let key = format!(
                "{}/{}/{}/{}",
                body["ownerId"]["entityType"].as_str().unwrap_or_default(),
                body["ownerId"]["id"].as_str().unwrap_or_default(),
                body["type"].as_str().unwrap_or_default(),
                body["name"].as_str().unwrap_or_default()
            );
            s.groups.insert(key, g.clone());
            j(StatusCode::OK, g)
        }
        ("GET", ["api", "entityGroup", gid, eid]) => {
            if s.members.contains(&(gid.to_string(), eid.to_string())) {
                j(StatusCode::OK, json!({ "id": { "id": eid } }))
            } else {
                j(StatusCode::NOT_FOUND, json!({ "message": "not found" }))
            }
        }
        ("GET", ["api", "widgetTypes"]) => j(
            StatusCode::OK,
            page(vec![
                json!({ "id": { "id": "99999999-9999-9999-9999-999999999999" }, "fqn": "system.cards.value_card",
                "name": "Value card", "widgetType": "latest", "description": "Shows a value", "image": "data:image/png;base64,AAAA" }),
            ]),
        ),
        ("GET", ["api", "widgetType"])
            if query.get("fqn").map(String::as_str) == Some("no.descriptor") =>
        {
            j(
                StatusCode::OK,
                json!({ "fqn": "no.descriptor", "name": "Broken" }),
            )
        }
        ("GET", ["api", "widgetType"])
            if query.get("fqn").map(String::as_str) == Some("bad.defaultconfig") =>
        {
            j(
                StatusCode::OK,
                json!({ "fqn": "bad.defaultconfig", "descriptor": { "type": "static", "defaultConfig": "{not json" } }),
            )
        }
        ("GET", ["api", "widgetType"]) => j(
            StatusCode::OK,
            json!({ "id": { "id": "99999999-9999-9999-9999-999999999999" }, "fqn": query.get("fqn"), "name": "Value card",
                "descriptor": { "type": "latest", "sizeX": 3, "sizeY": 2,
                    "templateHtml": "<div></div>", "templateCss": ".a{}", "controllerScript": "self.onInit = function() {}",
                    "resources": [], "defaultConfig": "{\"showTitle\":true,\"settings\":{\"label\":\"x\"}}" } }),
        ),
        ("GET", ["api", "widgetType", id]) => match s.widget_types.get(*id) {
            Some(w) => j(StatusCode::OK, w.clone()),
            None => j(StatusCode::NOT_FOUND, json!({ "message": "not found" })),
        },
        ("POST", ["api", "widgetType"]) => {
            if customer {
                return j(
                    StatusCode::FORBIDDEN,
                    json!({ "message": "You don't have permission to perform this operation!" }),
                );
            }
            let id = match body["id"]["id"].as_str() {
                Some(id) => id.to_string(),
                None => s.id(),
            };
            let mut w = body.clone();
            w["id"] = json!({ "id": id });
            if w["fqn"].is_null() {
                w["fqn"] = json!(format!(
                    "tenant.{}",
                    body["name"]
                        .as_str()
                        .unwrap_or("w")
                        .to_lowercase()
                        .replace(' ', "_")
                ));
            }
            s.widget_types.insert(id, w.clone());
            j(StatusCode::OK, w)
        }
        ("GET", ["api", "widgetsBundles"]) => j(StatusCode::OK, page(s.bundles.clone())),
        ("POST", ["api", "widgetsBundle"]) => {
            if customer {
                return j(
                    StatusCode::FORBIDDEN,
                    json!({ "message": "You don't have permission to perform this operation!" }),
                );
            }
            let id = s.id();
            let mut b = body.clone();
            if !s.no_ids {
                b["id"] = json!({ "id": id });
            }
            s.bundles.push(b.clone());
            j(StatusCode::OK, b)
        }
        ("GET", ["api", "widgetTypeFqns"]) => {
            let b = query.get("widgetsBundleId").cloned().unwrap_or_default();
            j(
                StatusCode::OK,
                json!(s.bundle_fqns.get(&b).cloned().unwrap_or_default()),
            )
        }
        ("POST", ["api", "widgetsBundle", id, "widgetTypeFqns"]) => {
            let list: Vec<String> = serde_json::from_value(body).unwrap_or_default();
            s.bundle_fqns.insert(id.to_string(), list);
            StatusCode::OK.into_response() // empty body, like ThingsBoard
        }
        _ => j(
            StatusCode::NOT_FOUND,
            json!({ "message": format!("mock: unknown {m} {path}") }),
        ),
    }
}

fn url_decode_pairs(q: &str) -> HashMap<String, String> {
    reqwest::Url::parse(&format!("http://x/?{q}"))
        .unwrap()
        .query_pairs()
        .into_owned()
        .collect()
}

/// Everything the server logged, across all tests in this test binary.
pub static LOGS: Mutex<Vec<u8>> = Mutex::new(Vec::new());

struct LogWriter;
impl std::io::Write for LogWriter {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        LOGS.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

pub fn logs() -> String {
    String::from_utf8_lossy(&LOGS.lock().unwrap()).into_owned()
}

pub struct Env {
    pub url: String,
    pub app: Arc<App>,
    pub mock: Shared,
    pub http: reqwest::Client,
    ct: CancellationToken,
}

impl Drop for Env {
    fn drop(&mut self) {
        self.ct.cancel();
    }
}

async fn serve(router: Router, ct: CancellationToken) -> String {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        axum::serve(l, router)
            .with_graceful_shutdown(ct.cancelled_owned())
            .await
            .unwrap();
    });
    format!("http://localhost:{port}")
}

pub async fn start() -> Env {
    // Logs are captured (not printed) so tests can check that no secret is ever logged.
    let _ = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::DEBUG)
        .with_ansi(false)
        .with_writer(|| LogWriter)
        .try_init();
    let ct = CancellationToken::new();
    let mock: Shared = Arc::default();
    // "evil" host: only counts hits. The API key must never arrive here.
    let evil_mock = mock.clone();
    let evil = serve(
        Router::new().fallback(move || {
            let m = evil_mock.clone();
            async move {
                m.lock().unwrap().evil_hits += 1;
                "gotcha"
            }
        }),
        ct.clone(),
    )
    .await;
    let tb_url = serve(
        Router::new()
            .fallback(handle)
            .with_state((mock.clone(), evil)),
        ct.clone(),
    )
    .await;

    // Bind first to learn the port, then build the app with that public URL.
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://localhost:{}", l.local_addr().unwrap().port());
    let app = Arc::new(
        App::new(
            url.clone(),
            tb_url,
            &[vec![7; 32]],
            vec![REDIRECT.to_string()],
        )
        .unwrap(),
    );
    let router = tb_mcp::router(app.clone(), ct.child_token());
    let c = ct.clone();
    tokio::spawn(async move {
        axum::serve(l, router)
            .with_graceful_shutdown(c.cancelled_owned())
            .await
            .unwrap();
    });
    let http = reqwest::Client::builder()
        .redirect(Policy::none())
        .build()
        .unwrap();
    Env {
        url,
        app,
        mock,
        http,
        ct,
    }
}

pub struct Login {
    pub client_id: String,
    pub verifier: String,
    pub challenge: String,
    pub csrf: String,
    pub sealed_form: String,
    pub consent_html: String,
}

pub struct Tokens {
    pub client_id: String,
    pub access: String,
    pub refresh: String,
}

pub fn pkce() -> (String, String) {
    let verifier = format!(
        "{}{}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    );
    let challenge = B64.encode(Sha256::digest(verifier.as_bytes()));
    (verifier, challenge)
}

pub fn query_of(location: &str) -> HashMap<String, String> {
    reqwest::Url::parse(location)
        .unwrap()
        .query_pairs()
        .into_owned()
        .collect()
}

impl Env {
    pub async fn register(&self) -> String {
        let r = self
            .http
            .post(format!("{}/register", self.url))
            .json(&json!({ "redirect_uris": [REDIRECT], "client_name": "Claude" }))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 201);
        r.json::<Value>().await.unwrap()["client_id"]
            .as_str()
            .unwrap()
            .to_string()
    }

    pub fn authorize_url(
        &self,
        client_id: &str,
        challenge: &str,
        extra: &[(&str, &str)],
    ) -> String {
        let mut u = reqwest::Url::parse(&format!("{}/authorize", self.url)).unwrap();
        let resource = format!("{}/mcp", self.url);
        let mut params: Vec<(&str, &str)> = vec![
            ("response_type", "code"),
            ("client_id", client_id),
            ("redirect_uri", REDIRECT),
            ("code_challenge", challenge),
            ("code_challenge_method", "S256"),
            ("state", "st-1"),
            ("resource", &resource),
        ];
        for (k, v) in extra {
            params.retain(|(pk, _)| pk != k);
            if !v.is_empty() {
                params.push((k, v));
            }
        }
        u.query_pairs_mut().extend_pairs(params);
        u.to_string()
    }

    /// Register + GET /authorize; returns what the browser has after the consent page loaded.
    pub async fn begin(&self) -> Login {
        self.begin_with(self.register().await, &[]).await
    }

    /// GET /authorize for an existing client with extra/overridden query parameters.
    pub async fn begin_with(&self, client_id: String, extra: &[(&str, &str)]) -> Login {
        let (verifier, challenge) = pkce();
        let r = self
            .http
            .get(self.authorize_url(&client_id, &challenge, extra))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200);
        let cookie = r.headers()["set-cookie"].to_str().unwrap().to_string();
        let csrf = cookie
            .split(';')
            .next()
            .unwrap()
            .split('=')
            .nth(1)
            .unwrap()
            .to_string();
        let html = r.text().await.unwrap();
        let sealed_form = html
            .split("name=req value=\"")
            .nth(1)
            .unwrap()
            .split('"')
            .next()
            .unwrap()
            .to_string();
        Login {
            client_id,
            verifier,
            challenge,
            csrf,
            sealed_form,
            consent_html: html,
        }
    }

    pub async fn submit(
        &self,
        l: &Login,
        cookie: Option<&str>,
        form: &[(&str, &str)],
    ) -> reqwest::Response {
        let mut f: Vec<(&str, &str)> = vec![("req", &l.sealed_form)];
        f.extend_from_slice(form);
        let mut req = self.http.post(format!("{}/authorize", self.url)).form(&f);
        if let Some(c) = cookie {
            req = req.header("cookie", format!("__Host-tbmcp_csrf={c}"));
        }
        req.send().await.unwrap()
    }

    /// Approve with `key`; returns the authorization code.
    pub async fn approve(&self, l: &Login, key: &str, write: bool) -> String {
        let mut form = vec![("api_key", key), ("action", "approve")];
        if write {
            form.push(("write", "1"));
        }
        let r = self.submit(l, Some(&l.csrf), &form).await;
        assert!(
            r.status().is_redirection(),
            "approve failed: {}",
            r.status()
        );
        let q = query_of(r.headers()["location"].to_str().unwrap());
        assert_eq!(q.get("state").map(String::as_str), Some("st-1"));
        q["code"].clone()
    }

    pub async fn token(&self, form: &[(&str, &str)]) -> (u16, Value) {
        let r = self
            .http
            .post(format!("{}/token", self.url))
            .form(form)
            .send()
            .await
            .unwrap();
        let s = r.status().as_u16();
        (s, r.json().await.unwrap_or(Value::Null))
    }

    pub async fn exchange(&self, l: &Login, code: &str) -> (u16, Value) {
        self.token(&[
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", REDIRECT),
            ("client_id", &l.client_id),
            ("code_verifier", &l.verifier),
        ])
        .await
    }

    pub async fn login(&self, key: &str, write: bool) -> Tokens {
        let l = self.begin().await;
        let code = self.approve(&l, key, write).await;
        let (s, t) = self.exchange(&l, &code).await;
        assert_eq!(s, 200, "{t}");
        Tokens {
            client_id: l.client_id,
            access: t["access_token"].as_str().unwrap().into(),
            refresh: t["refresh_token"].as_str().unwrap().into(),
        }
    }

    /// Raw JSON-RPC POST to /mcp.
    pub async fn rpc(&self, bearer: Option<&str>, method: &str, params: Value) -> (u16, Value) {
        let mut req = self
            .http
            .post(format!("{}/mcp", self.url))
            .header("accept", "application/json, text/event-stream")
            .header("mcp-protocol-version", "2025-11-25")
            .json(&json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params }));
        if let Some(b) = bearer {
            req = req.bearer_auth(b);
        }
        let r = req.send().await.unwrap();
        let s = r.status().as_u16();
        let text = r.text().await.unwrap();
        // json_response mode returns JSON; fall back to the last SSE data line.
        let body = serde_json::from_str(&text).unwrap_or_else(|_| {
            text.lines()
                .filter_map(|l| l.strip_prefix("data:"))
                .rfind(|d| !d.trim().is_empty())
                .and_then(|d| serde_json::from_str(d).ok())
                .unwrap_or(Value::Null)
        });
        (s, body)
    }

    /// Call a tool; returns (is_error, text, parsed JSON if the text is JSON).
    pub async fn call(&self, bearer: &str, tool: &str, args: Value) -> (bool, String, Value) {
        let (s, r) = self
            .rpc(
                Some(bearer),
                "tools/call",
                json!({ "name": tool, "arguments": args }),
            )
            .await;
        assert_eq!(s, 200, "tools/call {tool}: {r}");
        let res = &r["result"];
        assert!(!res.is_null(), "protocol error for {tool}: {r}");
        let text = res["content"][0]["text"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        let parsed = serde_json::from_str(&text).unwrap_or(Value::Null);
        (res["isError"].as_bool().unwrap_or(false), text, parsed)
    }

    /// Decrypt one of our tokens, change it, seal it again with the server key.
    pub fn reseal(&self, purpose: &str, token: &str, f: impl FnOnce(&mut Value)) -> String {
        let mut v: Value = self.app.sealer.open(purpose, token).expect("token opens");
        f(&mut v);
        self.app.sealer.seal(purpose, &v)
    }
}

pub fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}
