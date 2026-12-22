use std::time::Duration;
use tracing::error;
use wazuh_cert_oauth2_model::models::errors::{AppError, AppResult};
use wazuh_cert_oauth2_model::services::http_client::HttpClient;

use crate::handlers::enrollment::get_enrollment_report;
use crate::handlers::evict::internal_evict;
use crate::handlers::health::health;
use crate::handlers::webhook::send_webhook;
use crate::opts::Opt;
use crate::state::{ProxyState, SpoolBackend, spawn_spool_processor};

pub async fn build_state(opt: &Opt) -> AppResult<ProxyState> {
    let http_client = HttpClient::new_with_defaults()?;
    // Spool backend: PostgreSQL when DATABASE_URL is set (system of record),
    // otherwise fall back to the on-disk JSON spool directory.
    let spool_backend = match opt.database_url.as_deref().map(str::trim) {
        Some(url) if !url.is_empty() => {
            // The spool_item table is created by the shared migrations in the
            // model crate (same database as the server's ledger/CRL).
            let pool = sqlx::postgres::PgPoolOptions::new()
                .max_connections(5)
                .connect(url)
                .await
                .map_err(|e| {
                    AppError::UpstreamError(format!("failed to connect to database: {}", e))
                })?;
            wazuh_cert_oauth2_model::run_spool_migrations(&pool)
                .await
                .map_err(|e| AppError::UpstreamError(format!("failed to run migrations: {}", e)))?;
            SpoolBackend::Postgres(pool)
        }
        _ => {
            let dead_letter_dir = opt.spool_dead_letter_dir.clone().unwrap_or_else(|| {
                opt.spool_dir
                    .parent()
                    .unwrap_or_else(|| std::path::Path::new("."))
                    .join("dead-letter")
            });
            SpoolBackend::Dir {
                dir: opt.spool_dir.clone(),
                dead_letter_dir,
            }
        }
    };
    let non_empty = |value: Option<String>| {
        value
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
    };
    let state = ProxyState::new(
        opt.server_base_url.clone(),
        spool_backend,
        http_client,
        opt.retry_attempts,
        Duration::from_millis(opt.retry_base_ms),
        Duration::from_millis(opt.retry_max_ms),
        Duration::from_secs(opt.spool_interval_secs),
        Duration::from_secs(opt.spool_evict_ttl_secs),
        non_empty(opt.proxy_bearer_token.clone()),
        non_empty(opt.oauth_issuer.clone()),
        non_empty(opt.oauth_client_id.clone()),
        non_empty(opt.oauth_client_secret.clone()),
        non_empty(opt.oauth_scope.clone()),
        non_empty(opt.oauth_audience.clone()),
        opt.keycloak_revoke_reason.clone(),
        non_empty(opt.webhook_basic_user.clone()),
        non_empty(opt.webhook_basic_password.clone()),
        non_empty(opt.webhook_api_key.clone()),
        non_empty(opt.webhook_bearer_token.clone()),
        non_empty(opt.github_token.clone()),
        non_empty(opt.github_repo_owner.clone()),
        non_empty(opt.github_repo_name.clone()),
        non_empty(opt.keycloak_admin_base_url.clone()),
        non_empty(opt.wazuh_manager_url.clone()),
        non_empty(opt.wazuh_api_user.clone()),
        non_empty(opt.wazuh_api_password.clone()),
        non_empty(opt.wazuh_api_token.clone()),
        opt.wazuh_eviction_grace_seconds,
        opt.wazuh_api_tls_verify,
        opt.wazuh_api_ca_bundle
            .clone()
            .filter(|p| !p.as_os_str().is_empty()),
    )?;
    Ok(state)
}

pub fn spawn_spool_bg(state: ProxyState) {
    let bg = state.clone();
    tokio::spawn(async move {
        if let Err(e) = spawn_spool_processor(bg).await {
            error!("spool processor exited: {}", e);
        }
    });
}

pub async fn launch_rocket(state: ProxyState) -> AppResult<()> {
    rocket::build()
        .manage(state)
        .mount("/", routes![health])
        .mount(
            "/api",
            routes![send_webhook, get_enrollment_report, internal_evict],
        )
        .launch()
        .await
        .map_err(|e| AppError::RocketError(Box::new(e)))?;
    Ok(())
}
