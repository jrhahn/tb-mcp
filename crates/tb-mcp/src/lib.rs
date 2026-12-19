pub mod tools;

use tb_oauth::App;

use axum::{Router, middleware};
use rmcp::transport::streamable_http_server::{
    StreamableHttpServerConfig, StreamableHttpService, session::local::LocalSessionManager,
};
use std::sync::Arc;
use tokio_util::sync::CancellationToken;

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
            tb_oauth::require_auth,
        ))
        .merge(tb_oauth::routes(app))
}
