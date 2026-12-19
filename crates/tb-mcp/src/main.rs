use anyhow::{Context, bail};
use base64::{Engine, engine::general_purpose::STANDARD};
use std::sync::Arc;
use tb_oauth::App;
use tokio_util::sync::CancellationToken;

const DEFAULT_REDIRECTS: &str =
    "https://claude.ai/api/mcp/auth_callback,https://claude.com/api/mcp/auth_callback";

fn env(name: &str) -> anyhow::Result<String> {
    std::env::var(name).with_context(|| format!("{name} is not set"))
}

/// https required, except for localhost during development.
fn checked_url(name: &str) -> anyhow::Result<String> {
    let raw = env(name)?;
    let url = reqwest::Url::parse(&raw).with_context(|| format!("{name} is not a URL"))?;
    let local = matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "::1"));
    if url.scheme() != "https" && !local {
        bail!("{name} must use https");
    }
    Ok(raw.trim_end_matches('/').to_string())
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();

    let public_url = checked_url("PUBLIC_URL")?;
    let tb_url = checked_url("TB_URL")?;
    let keys = env("TOKEN_KEYS")?
        .split(',')
        .map(|k| {
            STANDARD
                .decode(k.trim())
                .context("TOKEN_KEYS: invalid base64")
        })
        .collect::<anyhow::Result<Vec<_>>>()?;
    let redirect_allowlist = std::env::var("REDIRECT_URIS")
        .unwrap_or_else(|_| DEFAULT_REDIRECTS.into())
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    let bind = std::env::var("BIND").unwrap_or_else(|_| "0.0.0.0:8080".into());
    let app = Arc::new(App::new(public_url, tb_url, &keys, redirect_allowlist)?);
    let ct = CancellationToken::new();
    let router = tb_mcp::router(app.clone(), ct.child_token());

    let listener = tokio::net::TcpListener::bind(&bind).await?;
    tracing::info!(%bind, public_url = %app.public_url, tb = %app.tb.base, "tb-mcp listening");
    axum::serve(listener, router)
        .with_graceful_shutdown(async move {
            let _ = tokio::signal::ctrl_c().await;
            ct.cancel();
        })
        .await?;
    Ok(())
}
