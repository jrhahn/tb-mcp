//! Minimal OAuth 2.1 authorization server for MCP clients (Claude Desktop / claude.ai).
//!
//! - Public clients only, PKCE S256 mandatory, exact redirect_uri match against an allowlist;
//!   loopback redirects (Claude Code, Codex) match with any port (RFC 8252 §7.3).
//! - Dynamic Client Registration is stateless: the client_id is a sealed blob.
//! - The user proves identity by entering a ThingsBoard API key, which is checked
//!   against ThingsBoard and then carried only inside AES-256-GCM sealed tokens.
//! - Grants live in memory: revocation, refresh-token rotation with reuse detection
//!   and single-use codes work; a restart signs everyone out.

use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, Generate, KeyInit, Payload},
};
use axum::{
    Form, Json, Router,
    extract::{Query, Request, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    middleware::Next,
    response::{Html, IntoResponse, Redirect, Response},
    routing::{get, post},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::{SystemTime, UNIX_EPOCH},
};
use subtle::ConstantTimeEq;
use tb_client::Tb;
use uuid::Uuid;

const CODE_TTL: u64 = 60;
const ACCESS_TTL: u64 = 30 * 60;
const GRANT_TTL: u64 = 30 * 24 * 3600;
const AUTHZ_FORM_TTL: u64 = 10 * 60;
// ponytail: in-memory grant table, single instance only. Move to Redis/Postgres for HA.
const MAX_GRANTS: usize = 100_000;
const CSRF_COOKIE: &str = "__Host-tbmcp_csrf";

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

// ---------- sealing ----------

pub struct Sealer {
    /// First key encrypts; all keys decrypt (key rotation).
    keys: Vec<Aes256Gcm>,
}

impl Sealer {
    pub fn new(raw_keys: &[Vec<u8>]) -> anyhow::Result<Self> {
        let keys = raw_keys
            .iter()
            .map(|k| {
                Aes256Gcm::new_from_slice(k)
                    .map_err(|_| anyhow::anyhow!("TOKEN_KEYS entries must be 32 bytes"))
            })
            .collect::<anyhow::Result<Vec<_>>>()?;
        anyhow::ensure!(!keys.is_empty(), "TOKEN_KEYS is empty");
        Ok(Self { keys })
    }

    /// `purpose` is bound as AAD, so a token of one kind never validates as another.
    pub fn seal<T: Serialize>(&self, purpose: &str, claims: &T) -> String {
        let msg = serde_json::to_vec(claims).expect("claims serialize");
        let nonce = Nonce::generate();
        let ct = self.keys[0]
            .encrypt(
                &nonce,
                Payload {
                    msg: &msg,
                    aad: purpose.as_bytes(),
                },
            )
            .expect("aes-gcm encrypt");
        let mut out = nonce.to_vec();
        out.extend_from_slice(&ct);
        B64.encode(out)
    }

    pub fn open<T: DeserializeOwned>(&self, purpose: &str, token: &str) -> Option<T> {
        if token.len() > 8192 {
            return None;
        }
        let raw = B64.decode(token).ok()?;
        if raw.len() < 12 + 16 {
            return None;
        }
        let (n, ct) = raw.split_at(12);
        let nonce = Nonce::try_from(n).expect("split_at(12)");
        let msg = self.keys.iter().find_map(|k| {
            k.decrypt(
                &nonce,
                Payload {
                    msg: ct,
                    aad: purpose.as_bytes(),
                },
            )
            .ok()
        })?;
        serde_json::from_slice(&msg).ok()
    }
}

// ---------- claims ----------

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "lowercase")]
pub enum Scope {
    Read,
    Write,
}

impl Scope {
    fn as_str(self) -> &'static str {
        match self {
            Scope::Read => "tb:read",
            Scope::Write => "tb:read tb:write",
        }
    }
}

#[derive(Serialize, Deserialize)]
struct ClientClaims {
    name: String,
    redirect_uris: Vec<String>,
}

#[derive(Serialize, Deserialize)]
struct AuthzForm {
    client_id: String,
    client_name: String,
    redirect_uri: String,
    state: Option<String>,
    challenge: String,
    csrf: String,
    exp: u64,
}

#[derive(Serialize, Deserialize)]
struct CodeClaims {
    grant: Uuid,
    key: String,
    scope: Scope,
    client_id: String,
    redirect_uri: String,
    challenge: String,
    exp: u64,
}

#[derive(Serialize, Deserialize)]
struct AccessClaims {
    grant: Uuid,
    key: String,
    scope: Scope,
    aud: String,
    exp: u64,
}

#[derive(Serialize, Deserialize)]
struct RefreshClaims {
    grant: Uuid,
    key: String,
    scope: Scope,
    client_id: String,
    generation: u64,
}

/// Attached to authenticated /mcp requests; tools read it from the HTTP parts.
#[derive(Clone)]
pub struct Session {
    pub key: String,
    pub scope: Scope,
    pub grant: Uuid,
}

// ---------- grant table ----------

struct Grant {
    exp: u64,
    code_used: bool,
    generation: u64,
}

#[derive(Default)]
pub struct Grants(Mutex<HashMap<Uuid, Grant>>);

impl Grants {
    fn create(&self) -> Option<Uuid> {
        let mut m = self.0.lock().unwrap();
        let t = now();
        m.retain(|_, g| g.exp > t);
        if m.len() >= MAX_GRANTS {
            return None;
        }
        let id = Uuid::new_v4();
        m.insert(
            id,
            Grant {
                exp: t + GRANT_TTL,
                code_used: false,
                generation: 0,
            },
        );
        Some(id)
    }

    /// Test hook: fill the table so the next login hits the capacity limit.
    #[doc(hidden)]
    pub fn fill_for_test(&self) {
        let mut m = self.0.lock().unwrap();
        for _ in m.len()..MAX_GRANTS {
            m.insert(
                Uuid::new_v4(),
                Grant {
                    exp: now() + 60,
                    code_used: false,
                    generation: 0,
                },
            );
        }
    }

    fn alive(&self, id: &Uuid) -> bool {
        self.0
            .lock()
            .unwrap()
            .get(id)
            .is_some_and(|g| g.exp > now())
    }

    fn revoke(&self, id: &Uuid) {
        self.0.lock().unwrap().remove(id);
    }

    /// Single use. A replayed code revokes the grant (RFC 9700 §4.5).
    fn use_code(&self, id: &Uuid) -> Option<u64> {
        let mut m = self.0.lock().unwrap();
        let g = m.get_mut(id)?;
        if g.code_used || g.exp <= now() {
            m.remove(id);
            return None;
        }
        g.code_used = true;
        g.generation = 1;
        Some(1)
    }

    /// Rotation with reuse detection: an old refresh token revokes the whole grant.
    fn rotate(&self, id: &Uuid, presented: u64) -> Option<u64> {
        let mut m = self.0.lock().unwrap();
        let g = m.get_mut(id)?;
        if g.exp <= now() || g.generation != presented {
            m.remove(id);
            return None;
        }
        g.generation += 1;
        Some(g.generation)
    }
}

// ---------- routes ----------

pub fn routes(app: Arc<App>) -> Router {
    Router::new()
        .route(
            "/.well-known/oauth-protected-resource",
            get(protected_resource),
        )
        .route(
            "/.well-known/oauth-protected-resource/mcp",
            get(protected_resource),
        )
        .route("/.well-known/oauth-authorization-server", get(as_metadata))
        .route("/register", post(register))
        .route("/authorize", get(authorize_form).post(authorize_submit))
        .route("/token", post(token))
        .route("/revoke", post(revoke))
        .with_state(app)
}

fn resource(app: &App) -> String {
    format!("{}/mcp", app.public_url)
}

async fn protected_resource(State(app): State<Arc<App>>) -> impl IntoResponse {
    Json(json!({
        "resource": resource(&app),
        "authorization_servers": [app.public_url],
        "scopes_supported": ["tb:read", "tb:write"],
        "bearer_methods_supported": ["header"],
    }))
}

async fn as_metadata(State(app): State<Arc<App>>) -> impl IntoResponse {
    let u = &app.public_url;
    Json(json!({
        "issuer": u,
        "authorization_endpoint": format!("{u}/authorize"),
        "token_endpoint": format!("{u}/token"),
        "registration_endpoint": format!("{u}/register"),
        "revocation_endpoint": format!("{u}/revoke"),
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["none"],
        "revocation_endpoint_auth_methods_supported": ["none"],
        "scopes_supported": ["tb:read", "tb:write"],
        "authorization_response_iss_parameter_supported": true,
    }))
}

fn oauth_error(status: StatusCode, error: &str, desc: &str) -> Response {
    (
        status,
        [(header::CACHE_CONTROL, "no-store")],
        Json(json!({ "error": error, "error_description": desc })),
    )
        .into_response()
}

#[derive(Deserialize)]
struct RegisterReq {
    #[serde(default)]
    redirect_uris: Vec<String>,
    client_name: Option<String>,
    token_endpoint_auth_method: Option<String>,
}

async fn register(State(app): State<Arc<App>>, Json(req): Json<RegisterReq>) -> Response {
    if req.redirect_uris.is_empty() || req.redirect_uris.len() > 5 {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_redirect_uri",
            "1-5 redirect_uris required",
        );
    }
    if let Some(bad) = req
        .redirect_uris
        .iter()
        .find(|u| !redirect_allowed(&app, u))
    {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_redirect_uri",
            &format!("redirect_uri not allowed: {bad}"),
        );
    }
    if req
        .token_endpoint_auth_method
        .as_deref()
        .is_some_and(|m| m != "none")
    {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_client_metadata",
            "only public clients (none) are supported",
        );
    }
    let name: String = req
        .client_name
        .unwrap_or_else(|| "MCP client".into())
        .chars()
        .take(80)
        .collect();
    let client_id = app.sealer.seal(
        "client",
        &ClientClaims {
            name: name.clone(),
            redirect_uris: req.redirect_uris.clone(),
        },
    );
    (
        StatusCode::CREATED,
        [(header::CACHE_CONTROL, "no-store")],
        Json(json!({
            "client_id": client_id,
            "client_name": name,
            "redirect_uris": req.redirect_uris,
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "token_endpoint_auth_method": "none",
        })),
    )
        .into_response()
}

#[derive(Deserialize)]
struct AuthorizeQuery {
    response_type: Option<String>,
    client_id: Option<String>,
    redirect_uri: Option<String>,
    code_challenge: Option<String>,
    code_challenge_method: Option<String>,
    state: Option<String>,
    resource: Option<String>,
}

async fn authorize_form(State(app): State<Arc<App>>, Query(q): Query<AuthorizeQuery>) -> Response {
    // Until client_id and redirect_uri are verified, errors are shown, never redirected.
    let Some(client) = q
        .client_id
        .as_deref()
        .and_then(|c| app.sealer.open::<ClientClaims>("client", c))
    else {
        return error_page("Unknown client. Re-add the connector in your MCP client.");
    };
    let Some(redirect_uri) = q.redirect_uri.clone().filter(|r| {
        redirect_allowed(&app, r) && client.redirect_uris.iter().any(|c| same_redirect(c, r))
    }) else {
        return error_page("redirect_uri is not registered for this client.");
    };
    let fail = |e: &str| redirect_error(&app, &redirect_uri, q.state.as_deref(), e);
    if q.response_type.as_deref() != Some("code") {
        return fail("unsupported_response_type");
    }
    if q.code_challenge_method.as_deref() != Some("S256") {
        return fail("invalid_request");
    }
    let Some(challenge) = q
        .code_challenge
        .clone()
        .filter(|c| (43..=128).contains(&c.len()))
    else {
        return fail("invalid_request");
    };
    if q.resource.as_deref().is_some_and(|r| r != resource(&app)) {
        return fail("invalid_target");
    }
    if q.state.as_deref().is_some_and(|s| s.len() > 1024) {
        return fail("invalid_request");
    }

    let csrf = Uuid::new_v4().simple().to_string();
    let form = AuthzForm {
        client_id: q.client_id.unwrap_or_default(),
        client_name: client.name,
        redirect_uri,
        state: q.state,
        challenge,
        csrf: csrf.clone(),
        exp: now() + AUTHZ_FORM_TTL,
    };
    let mut resp = consent_page(&app, &form, &app.sealer.seal("authz", &form), None);
    let cookie = format!(
        "{CSRF_COOKIE}={csrf}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age={AUTHZ_FORM_TTL}"
    );
    resp.headers_mut()
        .append(header::SET_COOKIE, HeaderValue::from_str(&cookie).unwrap());
    resp
}

#[derive(Deserialize)]
struct AuthorizeSubmit {
    req: String,
    api_key: Option<String>,
    write: Option<String>,
    action: String,
}

async fn authorize_submit(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Form(f): Form<AuthorizeSubmit>,
) -> Response {
    let Some(form) = app
        .sealer
        .open::<AuthzForm>("authz", &f.req)
        .filter(|a| a.exp > now())
    else {
        return error_page(
            "This login form expired. Start the connection again from your MCP client.",
        );
    };
    let cookie_ok = cookie(&headers, CSRF_COOKIE)
        .is_some_and(|c| bool::from(c.as_bytes().ct_eq(form.csrf.as_bytes())));
    if !cookie_ok {
        return error_page(
            "Login form check failed (cookie missing). Enable cookies and try again.",
        );
    }
    if f.action != "approve" {
        return redirect_error(
            &app,
            &form.redirect_uri,
            form.state.as_deref(),
            "access_denied",
        );
    }
    let key = f.api_key.unwrap_or_default().trim().to_string();
    if key.is_empty() || key.len() > 512 || key.chars().any(|c| c.is_control()) {
        return consent_page(
            &app,
            &form,
            &f.req,
            Some("Please enter a valid ThingsBoard API key."),
        );
    }
    let user = match app.tb.whoami(&key).await {
        Ok(u) => u,
        Err(e) => {
            tracing::info!(status = ?e.status, "login rejected by ThingsBoard");
            return consent_page(
                &app,
                &form,
                &f.req,
                Some("ThingsBoard rejected this API key."),
            );
        }
    };
    let Some(grant) = app.grants.create() else {
        return error_page("Server is at capacity. Try again later.");
    };
    let scope = if f.write.is_some() {
        Scope::Write
    } else {
        Scope::Read
    };
    tracing::info!(%grant, ?scope, authority = user.get("authority").and_then(|v| v.as_str()), "grant created");
    let code = app.sealer.seal(
        "code",
        &CodeClaims {
            grant,
            key,
            scope,
            client_id: form.client_id,
            redirect_uri: form.redirect_uri.clone(),
            challenge: form.challenge,
            exp: now() + CODE_TTL,
        },
    );
    let mut params = vec![("code", code.as_str()), ("iss", app.public_url.as_str())];
    if let Some(s) = form.state.as_deref() {
        params.push(("state", s));
    }
    redirect_with(&form.redirect_uri, &params)
}

#[derive(Deserialize)]
struct TokenReq {
    grant_type: String,
    code: Option<String>,
    redirect_uri: Option<String>,
    code_verifier: Option<String>,
    client_id: Option<String>,
    refresh_token: Option<String>,
    resource: Option<String>,
}

async fn token(State(app): State<Arc<App>>, Form(r): Form<TokenReq>) -> Response {
    let bad = |e: &str| oauth_error(StatusCode::BAD_REQUEST, e, "");
    if r.resource.as_deref().is_some_and(|x| x != resource(&app)) {
        return bad("invalid_target");
    }
    match r.grant_type.as_str() {
        "authorization_code" => {
            let Some(c) = r
                .code
                .as_deref()
                .and_then(|c| app.sealer.open::<CodeClaims>("code", c))
            else {
                return bad("invalid_grant");
            };
            let verifier = r.code_verifier.unwrap_or_default();
            let pkce_ok = (43..=128).contains(&verifier.len())
                && bool::from(
                    B64.encode(Sha256::digest(verifier.as_bytes()))
                        .as_bytes()
                        .ct_eq(c.challenge.as_bytes()),
                );
            if c.exp <= now()
                || !pkce_ok
                || r.redirect_uri.as_deref() != Some(c.redirect_uri.as_str())
                || r.client_id.as_deref() != Some(c.client_id.as_str())
            {
                return bad("invalid_grant");
            }
            let Some(generation) = app.grants.use_code(&c.grant) else {
                return bad("invalid_grant");
            };
            issue(&app, c.grant, c.key, c.scope, c.client_id, generation)
        }
        "refresh_token" => {
            let Some(rt) = r
                .refresh_token
                .as_deref()
                .and_then(|t| app.sealer.open::<RefreshClaims>("refresh", t))
            else {
                return bad("invalid_grant");
            };
            if r.client_id.as_deref() != Some(rt.client_id.as_str()) {
                return bad("invalid_grant");
            }
            let Some(generation) = app.grants.rotate(&rt.grant, rt.generation) else {
                tracing::warn!(grant = %rt.grant, "refresh token reuse or expired grant, grant revoked");
                return bad("invalid_grant");
            };
            issue(&app, rt.grant, rt.key, rt.scope, rt.client_id, generation)
        }
        _ => bad("unsupported_grant_type"),
    }
}

fn issue(
    app: &App,
    grant: Uuid,
    key: String,
    scope: Scope,
    client_id: String,
    generation: u64,
) -> Response {
    let access = app.sealer.seal(
        "access",
        &AccessClaims {
            grant,
            key: key.clone(),
            scope,
            aud: resource(app),
            exp: now() + ACCESS_TTL,
        },
    );
    let refresh = app.sealer.seal(
        "refresh",
        &RefreshClaims {
            grant,
            key,
            scope,
            client_id,
            generation,
        },
    );
    (
        [(header::CACHE_CONTROL, "no-store")],
        Json(json!({
            "access_token": access,
            "token_type": "Bearer",
            "expires_in": ACCESS_TTL,
            "refresh_token": refresh,
            "scope": scope.as_str(),
        })),
    )
        .into_response()
}

#[derive(Deserialize)]
struct RevokeReq {
    token: String,
}

async fn revoke(State(app): State<Arc<App>>, Form(r): Form<RevokeReq>) -> StatusCode {
    let grant = app
        .sealer
        .open::<AccessClaims>("access", &r.token)
        .map(|a| a.grant)
        .or_else(|| {
            app.sealer
                .open::<RefreshClaims>("refresh", &r.token)
                .map(|t| t.grant)
        });
    if let Some(g) = grant {
        app.grants.revoke(&g);
        tracing::info!(grant = %g, "grant revoked");
    }
    StatusCode::OK // RFC 7009: always 200
}

/// Middleware for /mcp: Bearer token -> Session in request extensions.
pub async fn require_auth(State(app): State<Arc<App>>, mut req: Request, next: Next) -> Response {
    let token = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "));
    let claims = token
        .and_then(|t| app.sealer.open::<AccessClaims>("access", t))
        .filter(|c| c.exp > now() && c.aud == resource(&app) && app.grants.alive(&c.grant));
    let Some(c) = claims else {
        let challenge = format!(
            "Bearer resource_metadata=\"{}/.well-known/oauth-protected-resource/mcp\"{}",
            app.public_url,
            if token.is_some() {
                ", error=\"invalid_token\""
            } else {
                ""
            }
        );
        return (
            StatusCode::UNAUTHORIZED,
            [(header::WWW_AUTHENTICATE, challenge)],
        )
            .into_response();
    };
    req.extensions_mut().insert(Session {
        key: c.key,
        scope: c.scope,
        grant: c.grant,
    });
    next.run(req).await
}

// ---------- html ----------

fn esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

/// Loopback redirect URI of a native client (`http://127.0.0.1|[::1]|localhost:<port>/path`),
/// returned without its port. Strict: canonical form only, no userinfo, no fragment.
fn loopback_without_port(uri: &str) -> Option<String> {
    let u = reqwest::Url::parse(uri).ok()?;
    let host = u.host_str()?;
    (u.scheme() == "http"
        && matches!(host, "127.0.0.1" | "[::1]" | "localhost")
        && u.username().is_empty()
        && u.password().is_none()
        && u.fragment().is_none()
        && u.as_str() == uri)
        .then(|| format!("{host}{}?{}", u.path(), u.query().unwrap_or_default()))
}

fn redirect_allowed(app: &App, uri: &str) -> bool {
    app.redirect_allowlist.iter().any(|a| a == uri) || loopback_without_port(uri).is_some()
}

/// Exact match, except that loopback URIs ignore the port: native clients pick a free
/// port per login, which may differ from the one they registered (RFC 8252 §7.3).
fn same_redirect(registered: &str, requested: &str) -> bool {
    registered == requested
        || loopback_without_port(registered)
            .is_some_and(|r| Some(r) == loopback_without_port(requested))
}

fn origin_of(url: &str) -> &str {
    // scheme://host[:port] — redirect URIs are allowlisted, so this is well-formed.
    let after = url.find("://").map_or(0, |i| i + 3);
    url[after..].find('/').map_or(url, |i| &url[..after + i])
}

fn page(body: String, form_action_extra: &str) -> Response {
    let csp = format!(
        "default-src 'none'; style-src 'unsafe-inline'; form-action 'self' {form_action_extra}; frame-ancestors 'none'; base-uri 'none'"
    );
    (
        [
            (header::CONTENT_SECURITY_POLICY, csp),
            (header::X_FRAME_OPTIONS, "DENY".into()),
            (header::REFERRER_POLICY, "no-referrer".into()),
            (header::CACHE_CONTROL, "no-store".into()),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff".into()),
        ],
        Html(format!(
            "<!doctype html><html lang=en><meta charset=utf-8><meta name=viewport content='width=device-width'>\
             <title>Connect to ThingsBoard</title><style>body{{font:16px system-ui,sans-serif;max-width:32rem;margin:3rem auto;padding:0 1rem;color:#222}}\
             input[type=password]{{width:100%;padding:.5rem;font:inherit;box-sizing:border-box}}button{{padding:.5rem 1rem;font:inherit;margin-right:.5rem}}\
             .err{{color:#b00020}}.muted{{color:#666;font-size:.9rem}}code{{background:#f3f3f3;padding:0 .2rem}}</style>{body}</html>"
        )),
    )
        .into_response()
}

fn error_page(msg: &str) -> Response {
    let mut r = page(
        format!("<h1>Cannot connect</h1><p class=err>{}</p>", esc(msg)),
        "",
    );
    *r.status_mut() = StatusCode::BAD_REQUEST;
    r
}

fn consent_page(app: &App, f: &AuthzForm, sealed: &str, error: Option<&str>) -> Response {
    let target = origin_of(&f.redirect_uri);
    let err = error
        .map(|e| format!("<p class=err>{}</p>", esc(e)))
        .unwrap_or_default();
    page(
        format!(
            "<h1>Connect to ThingsBoard</h1>\
             <p><b>{client}</b> wants to access <code>{tb}</code> with your permissions.</p>\
             <p class=muted>After login you will be sent back to <b>{target}</b>. Continue only if you started this from your own MCP client.</p>{err}\
             <form method=post action=/authorize>\
             <input type=hidden name=req value=\"{req}\">\
             <p><label>ThingsBoard API key<br><input type=password name=api_key autocomplete=off required></label></p>\
             <p class=muted>Create a dedicated API key with an expiry date in ThingsBoard (profile &rarr; API keys).</p>\
             <p><label><input type=checkbox name=write value=1> Allow creating and changing dashboards and widgets (drafts only)</label></p>\
             <button name=action value=approve>Connect</button><button name=action value=deny formnovalidate>Cancel</button>\
             </form>",
            client = esc(&f.client_name),
            tb = esc(&app.tb.base),
            target = esc(target),
            req = esc(sealed),
        ),
        // Chrome applies form-action to the redirect after submit.
        target,
    )
}

fn redirect_with(uri: &str, params: &[(&str, &str)]) -> Response {
    let mut url = reqwest::Url::parse(uri).expect("allowlisted redirect_uri parses");
    url.query_pairs_mut().extend_pairs(params);
    let mut r = Redirect::to(url.as_str()).into_response();
    r.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

fn redirect_error(app: &App, uri: &str, state: Option<&str>, error: &str) -> Response {
    let mut params = vec![("error", error), ("iss", app.public_url.as_str())];
    if let Some(s) = state {
        params.push(("state", s));
    }
    redirect_with(uri, &params)
}

fn cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .find_map(|p| {
            p.trim()
                .strip_prefix(name)?
                .strip_prefix('=')
                .map(str::to_owned)
        })
}

/// Server state shared by the OAuth endpoints and the MCP endpoint.
pub struct App {
    pub public_url: String,
    /// Host (and port) of `public_url`, for Host header validation.
    pub host: String,
    pub redirect_allowlist: Vec<String>,
    pub sealer: Sealer,
    pub grants: Grants,
    pub tb: Tb,
}

impl App {
    pub fn new(
        public_url: String,
        tb_url: String,
        token_keys: &[Vec<u8>],
        redirect_allowlist: Vec<String>,
    ) -> anyhow::Result<Self> {
        let host = reqwest::Url::parse(&public_url)?.authority().to_string();
        Ok(Self {
            host,
            public_url: public_url.trim_end_matches('/').to_string(),
            redirect_allowlist,
            sealer: Sealer::new(token_keys)?,
            grants: Grants::default(),
            tb: Tb::new(tb_url),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_roundtrip_binds_purpose_and_rotates_keys() {
        let old = Sealer::new(&[vec![1; 32]]).unwrap();
        let t = old.seal("access", &json!({ "a": 1 }));
        assert_eq!(
            old.open::<serde_json::Value>("access", &t),
            Some(json!({ "a": 1 }))
        );
        assert!(
            old.open::<serde_json::Value>("refresh", &t).is_none(),
            "purpose must be bound"
        );
        let rotated = Sealer::new(&[vec![2; 32], vec![1; 32]]).unwrap();
        assert!(
            rotated.open::<serde_json::Value>("access", &t).is_some(),
            "old key still decrypts"
        );
        let mut tampered = B64.decode(&t).unwrap();
        *tampered.last_mut().unwrap() ^= 1;
        assert!(
            old.open::<serde_json::Value>("access", &B64.encode(tampered))
                .is_none()
        );
    }

    #[test]
    fn grants_single_use_code_and_refresh_reuse_detection() {
        let g = Grants::default();
        let id = g.create().unwrap();
        assert_eq!(g.use_code(&id), Some(1));
        assert_eq!(g.rotate(&id, 1), Some(2));
        assert!(g.rotate(&id, 1).is_none(), "reuse of old refresh token");
        assert!(!g.alive(&id), "reuse revokes the grant");
        let id2 = g.create().unwrap();
        g.use_code(&id2);
        assert!(g.use_code(&id2).is_none(), "code replay");
        assert!(!g.alive(&id2));
    }

    #[test]
    fn malformed_tokens_never_open() {
        let s = Sealer::new(&[vec![1; 32]]).unwrap();
        for t in [
            "",
            "AAAA",
            "!!!not base64!!!",
            &B64.encode([0u8; 27]),
            &B64.encode([0u8; 64]),
        ] {
            assert!(s.open::<serde_json::Value>("access", t).is_none(), "{t}");
        }
        // Valid seal, but the content is not the requested claims type.
        let t = s.seal("access", &json!("just a string"));
        assert!(s.open::<AccessClaims>("access", &t).is_none());
        assert!(Sealer::new(&[]).is_err());
        assert!(Sealer::new(&[vec![1; 16]]).is_err());
    }

    #[test]
    fn grant_table_is_bounded_and_drops_expired() {
        let g = Grants::default();
        g.fill_for_test();
        assert!(g.create().is_none(), "full table refuses new grants");
        {
            let mut m = g.0.lock().unwrap();
            for v in m.values_mut() {
                v.exp = now() - 1;
            }
        }
        let id = g.create().expect("expired grants are purged");
        assert_eq!(g.0.lock().unwrap().len(), 1);
        assert!(g.use_code(&Uuid::new_v4()).is_none());
        assert!(g.rotate(&Uuid::new_v4(), 1).is_none());
        g.0.lock().unwrap().get_mut(&id).unwrap().exp = now() - 1;
        assert!(!g.alive(&id));
        assert!(
            g.use_code(&id).is_none(),
            "expired grant cannot redeem its code"
        );
    }

    #[test]
    fn helpers() {
        assert_eq!(
            origin_of("https://claude.ai/api/mcp/auth_callback"),
            "https://claude.ai"
        );
        let mut h = HeaderMap::new();
        h.insert(
            header::COOKIE,
            HeaderValue::from_static("a=1; __Host-tbmcp_csrf=abc; b=2"),
        );
        assert_eq!(cookie(&h, CSRF_COOKIE).as_deref(), Some("abc"));
        assert_eq!(esc("<a href='x'>&"), "&lt;a href=&#39;x&#39;&gt;&amp;");
    }
}
