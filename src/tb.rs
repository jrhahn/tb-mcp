//! Minimal ThingsBoard REST client. Every call runs with the caller's own API key,
//! so ThingsBoard enforces that user's permissions. Paths are built only from
//! constants, validated UUIDs and enums; free text goes into query parameters.

use reqwest::{Method, StatusCode, redirect::Policy};
use serde_json::Value;
use std::time::Duration;

#[derive(Clone)]
pub struct Tb {
    http: reqwest::Client,
    pub base: String,
}

#[derive(Debug)]
pub struct TbError {
    pub status: Option<StatusCode>,
    pub message: String,
}

impl std::fmt::Display for TbError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.status {
            Some(s) => write!(f, "ThingsBoard {}: {}", s.as_u16(), self.message),
            None => write!(f, "ThingsBoard request failed: {}", self.message),
        }
    }
}

pub type TbResult<T = Value> = Result<T, TbError>;

const NULL_UUID: &str = "13814000-1dd2-11b2-8080-808080808080";

impl Tb {
    pub fn new(base: String) -> Self {
        let http = reqwest::Client::builder()
            // Never follow redirects: the API key must not leave for another host.
            .redirect(Policy::none())
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(30))
            .user_agent(concat!("tb-mcp/", env!("CARGO_PKG_VERSION")))
            .build()
            .expect("static reqwest configuration");
        Self {
            http,
            base: base.trim_end_matches('/').to_string(),
        }
    }

    async fn call(
        &self,
        key: &str,
        method: Method,
        path: &str,
        query: &[(&str, String)],
        body: Option<&Value>,
    ) -> TbResult {
        let mut req = self
            .http
            .request(method, format!("{}{}", self.base, path))
            .header("X-Authorization", format!("ApiKey {key}"))
            .query(query);
        if let Some(b) = body {
            req = req.json(b);
        }
        let resp = req.send().await.map_err(|e| TbError {
            status: None,
            // without_url: the URL is harmless, but keep error text short.
            message: e.without_url().to_string(),
        })?;
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        if !status.is_success() {
            let message = serde_json::from_str::<Value>(&text)
                .ok()
                .and_then(|v| v.get("message").and_then(Value::as_str).map(str::to_owned))
                .unwrap_or_else(|| text.chars().take(300).collect());
            return Err(TbError {
                status: Some(status),
                message,
            });
        }
        if text.is_empty() {
            return Ok(Value::Null);
        }
        serde_json::from_str(&text).map_err(|e| TbError {
            status: Some(status),
            message: e.to_string(),
        })
    }

    pub async fn get(&self, key: &str, path: &str, query: &[(&str, String)]) -> TbResult {
        self.call(key, Method::GET, path, query, None).await
    }

    pub async fn post(
        &self,
        key: &str,
        path: &str,
        query: &[(&str, String)],
        body: &Value,
    ) -> TbResult {
        self.call(key, Method::POST, path, query, Some(body)).await
    }

    /// Current user. Also used to verify an API key at login.
    pub async fn whoami(&self, key: &str) -> TbResult {
        self.get(key, "/api/auth/user", &[]).await
    }

    /// (ownerType, ownerId) of the user's own tenant or customer.
    pub fn owner_of(user: &Value) -> Option<(&'static str, String)> {
        let id = |k: &str| user.get(k)?.get("id")?.as_str().map(str::to_owned);
        match id("customerId") {
            Some(c) if c != NULL_UUID => Some(("CUSTOMER", c)),
            _ => Some(("TENANT", id("tenantId")?)),
        }
    }

    /// Find or create an entity group (PE) owned by the user's tenant/customer.
    pub async fn ensure_group(
        &self,
        key: &str,
        user: &Value,
        group_type: &str,
        name: &str,
    ) -> TbResult<String> {
        let (owner_type, owner_id) = Self::owner_of(user).ok_or_else(|| TbError {
            status: None,
            message: "cannot determine owner of current user".into(),
        })?;
        // `name` is a compile-time constant without '/', so it is safe as a path segment.
        let path = format!(
            "/api/entityGroup/{owner_type}/{owner_id}/{group_type}/{}",
            name.replace(' ', "%20")
        );
        let group = match self.get(key, &path, &[]).await {
            Ok(g) => g,
            Err(TbError {
                status: Some(StatusCode::NOT_FOUND),
                ..
            }) => {
                let body = serde_json::json!({
                    "name": name,
                    "type": group_type,
                    "ownerId": { "entityType": owner_type, "id": owner_id },
                    "additionalInfo": { "description": "Created by tb-mcp. Review before sharing." }
                });
                self.post(key, "/api/entityGroup", &[], &body).await?
            }
            Err(e) => return Err(e),
        };
        id_of(&group).ok_or_else(|| TbError {
            status: None,
            message: "entity group without id".into(),
        })
    }

    pub async fn in_group(&self, key: &str, group_id: &str, entity_id: &str) -> TbResult<bool> {
        match self
            .get(
                key,
                &format!("/api/entityGroup/{group_id}/{entity_id}"),
                &[],
            )
            .await
        {
            Ok(_) => Ok(true),
            Err(TbError {
                status: Some(StatusCode::NOT_FOUND),
                ..
            }) => Ok(false),
            Err(e) => Err(e),
        }
    }
}

/// `{"id": {"id": "<uuid>", ...}}` -> "<uuid>"
pub fn id_of(v: &Value) -> Option<String> {
    v.get("id")?.get("id")?.as_str().map(str::to_owned)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{Router, http::StatusCode as S, routing::get};
    use serde_json::json;

    /// ThingsBoard stand-in with fixed answers per path.
    async fn server() -> Tb {
        let app = Router::new()
            .route("/text", get(|| async { "not json" }))
            .route("/empty", get(|| async { S::OK }))
            .route(
                "/html-error",
                get(|| async { (S::BAD_GATEWAY, "<html>proxy error</html>") }),
            )
            .route(
                "/api/entityGroup/{a}/{b}/{c}/{d}",
                get(|| async { S::INTERNAL_SERVER_ERROR }),
            )
            .route(
                "/api/entityGroup/{a}/{b}",
                get(|| async { (S::FORBIDDEN, axum::Json(json!({ "message": "no" }))) }),
            );
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        tokio::spawn(async move {
            let _ = axum::serve(l, app).await;
        });
        Tb::new(format!("{url}/"))
    }

    #[tokio::test]
    async fn response_handling() {
        let tb = server().await;
        assert!(!tb.base.ends_with('/'), "trailing slash trimmed");
        let e = tb.get("k", "/text", &[]).await.unwrap_err();
        assert_eq!(
            e.status,
            Some(StatusCode::OK),
            "non-JSON success is an error"
        );
        assert_eq!(tb.get("k", "/empty", &[]).await.unwrap(), Value::Null);
        let e = tb.get("k", "/html-error", &[]).await.unwrap_err();
        assert_eq!(
            e.to_string(),
            "ThingsBoard 502: <html>proxy error</html>",
            "raw body when no JSON message"
        );
    }

    #[tokio::test]
    async fn unexpected_errors_propagate() {
        let tb = server().await;
        let user = json!({ "tenantId": { "id": "t" }, "customerId": { "id": NULL_UUID } });
        let e = tb
            .ensure_group("k", &user, "DASHBOARD", "AI Drafts")
            .await
            .unwrap_err();
        assert_eq!(
            e.status,
            Some(StatusCode::INTERNAL_SERVER_ERROR),
            "only 404 means 'create it'"
        );
        let e = tb.in_group("k", "g", "e").await.unwrap_err();
        assert_eq!(
            e.to_string(),
            "ThingsBoard 403: no",
            "only 404 means 'not a member'"
        );
        let e = tb
            .ensure_group("k", &json!({}), "DASHBOARD", "x")
            .await
            .unwrap_err();
        assert_eq!(
            e.to_string(),
            "ThingsBoard request failed: cannot determine owner of current user"
        );
    }

    #[tokio::test]
    async fn unreachable_thingsboard() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        drop(l); // nothing listens here now
        let e = Tb::new(format!("http://127.0.0.1:{port}"))
            .whoami("secret-key")
            .await
            .unwrap_err();
        assert_eq!(e.status, None);
        assert!(e.to_string().starts_with("ThingsBoard request failed:"));
        assert!(!e.to_string().contains("secret-key"));
    }

    #[test]
    fn owner_of_user() {
        let t = json!({ "tenantId": { "id": "t" }, "customerId": { "id": NULL_UUID } });
        assert_eq!(Tb::owner_of(&t), Some(("TENANT", "t".into())));
        let t = json!({ "tenantId": { "id": "t" } });
        assert_eq!(Tb::owner_of(&t), Some(("TENANT", "t".into())));
        let c = json!({ "tenantId": { "id": "t" }, "customerId": { "id": "c" } });
        assert_eq!(Tb::owner_of(&c), Some(("CUSTOMER", "c".into())));
        assert_eq!(Tb::owner_of(&json!({})), None);
        assert_eq!(Tb::owner_of(&json!({ "tenantId": {} })), None);
        assert_eq!(id_of(&json!({ "id": {} })), None);
        assert_eq!(id_of(&json!({ "id": { "id": "x" } })), Some("x".into()));
    }
}
