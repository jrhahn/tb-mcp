pub mod guard;
pub mod oauth;
pub mod tb;
pub mod tools;

use axum::{Router, middleware};
use rmcp::transport::streamable_http_server::{
    StreamableHttpServerConfig, StreamableHttpService, session::local::LocalSessionManager,
};
use std::sync::Arc;
use tokio_util::sync::CancellationToken;

pub struct App {
    pub public_url: String,
    /// Host (and port) of `public_url`, for Host header validation.
    pub host: String,
    pub redirect_allowlist: Vec<String>,
    pub sealer: oauth::Sealer,
    pub grants: oauth::Grants,
    pub tb: tb::Tb,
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
            sealer: oauth::Sealer::new(token_keys)?,
            grants: oauth::Grants::default(),
            tb: tb::Tb::new(tb_url),
        })
    }
}

/// The complete HTTP surface: OAuth endpoints plus the authenticated MCP endpoint.
pub fn router(app: Arc<App>, ct: CancellationToken) -> Router {
    let host = app.host.clone();
    let tb = app.tb.clone();
    let mcp = StreamableHttpService::new(
        move || Ok(tools::TbMcp::new(tb.clone())),
        Arc::new(LocalSessionManager::default()),
        StreamableHttpServerConfig::default()
            .with_legacy_session_mode(false)
            .with_json_response(true)
            .with_allowed_hosts([
                host.clone(),
                host.split(':').next().unwrap_or_default().to_string(),
            ])
            .with_max_request_body_bytes(2 << 20)
            .with_cancellation_token(ct),
    );
    Router::new()
        .route_service("/mcp", mcp)
        .route_layer(middleware::from_fn_with_state(
            app.clone(),
            oauth::require_auth,
        ))
        .merge(oauth::routes(app))
}
