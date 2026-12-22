#[macro_use]
extern crate rocket;

use std::time::Duration;

use crate::handlers::crl::{get_crl, get_revocations};
use crate::handlers::crl_fairing::CrlEtagFairing;
use crate::handlers::enrollment_token::create_enrollment_token;
use crate::handlers::health::health;
use crate::handlers::ledger::{
    get_active_ledger, get_all_ledger, get_ledger_by_subject, get_revoked_ledger,
};
use crate::handlers::register_agent::register_agent;
use crate::handlers::revoke::revoke;
use crate::models::enrollment_config::{EnrollmentConfig, MultiAgentPolicy};
use crate::models::oidc_state::OidcState;

mod handlers;
mod migrate;
mod models;
mod shared;
use crate::models::ca_config::CaProvider;
use crate::shared::crl::{CrlBackend, CrlState};
use crate::shared::ledger::{Ledger, LedgerBackend};
use crate::shared::opts::{Command, Opt, ServeOpt};
use clap::Parser;
use mimalloc::MiMalloc;
use tracing::info;
use wazuh_cert_oauth2_model::models::errors::{AppError, AppResult};
use wazuh_cert_oauth2_model::services::http_client::HttpClient;
use wazuh_cert_oauth2_model::services::logging::setup_logging;
use wazuh_cert_oauth2_model::services::wazuh::WazuhClient;

#[global_allocator]
static GLOBAL: MiMalloc = MiMalloc;

#[rocket::main]
async fn main() -> AppResult<()> {
    setup_logging("wazuh-cert-oauth2-server")?;

    info!("starting up");

    let opt = match Opt::try_parse() {
        Ok(opt) => opt,
        Err(e) => e.exit(),
    };

    match opt.command {
        Command::BackfillAgentNames(migrate_opt) => {
            migrate::v1::runner::run_migration(migrate_opt).await?;
            Ok(())
        }
        Command::ImportLedger(migrate_opt) => {
            migrate::v2::runner::run_migration(migrate_opt).await?;
            Ok(())
        }
        Command::Serve(serve_opt) => run_server(serve_opt).await,
    }
}

async fn run_server(opt: ServeOpt) -> AppResult<()> {
    let ServeOpt {
        oauth_issuer,
        kc_audiences,
        root_ca_path,
        root_ca_key_path,
        discovery_ttl_secs,
        jwks_ttl_secs,
        ca_cache_ttl_secs,
        crl_dist_url,
        crl_path,
        ledger_path,
        database_url,
        webhook_base_url,
        webhook_bearer_token,
        wazuh_manager_url,
        wazuh_api_user,
        wazuh_api_password,
        wazuh_api_token,
        wazuh_api_tls_verify,
        wazuh_api_ca_bundle,
        wazuh_enrollment_address,
        wazuh_enrollment_port,
        wazuh_enrollment_prefix,
        wazuh_enrollment_token_ttl_secs,
        wazuh_enrollment_token_max_uses,
        wazuh_enrollment_embed_ca,
        wazuh_multi_agent_roles,
    } = opt;
    let kc_audiences = kc_audiences.map(|a| a.split(",").map(|s| s.to_string()).collect());
    let multi_agent_roles: Vec<String> = wazuh_multi_agent_roles
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();
    let wazuh_manager_url = non_empty(wazuh_manager_url);
    let wazuh_api_user = non_empty(wazuh_api_user);
    let wazuh_api_password = non_empty(wazuh_api_password);
    let wazuh_api_token = non_empty(wazuh_api_token);
    let wazuh_api_ca_bundle = non_empty(wazuh_api_ca_bundle);
    let wazuh_enrollment_address = non_empty(wazuh_enrollment_address);
    let wazuh_enrollment_prefix = non_empty(wazuh_enrollment_prefix);

    // Shared HTTP client service with connection pooling
    let http_client = HttpClient::new_with_defaults()?;

    // Storage backends: PostgreSQL when DATABASE_URL is set (system of
    // record), otherwise fall back to the on-disk CSV ledger / file CRL for
    // local-dev / tests. An empty DATABASE_URL (e.g. a chart default of '')
    // is treated as unset. The pool is shared between the ledger and CRL.
    let (ledger, crl_backend) = match database_url.as_deref().map(str::trim) {
        Some(url) if !url.is_empty() => {
            info!("using PostgreSQL storage backend");
            let pool = sqlx::postgres::PgPoolOptions::new()
                // Sized to account for the long-lived CRL PgListener
                // connection plus concurrent ledger/CRL operations.
                .max_connections(10)
                .connect(url)
                .await
                .map_err(|e| {
                    AppError::UpstreamError(format!("failed to connect to database: {}", e))
                })?;
            wazuh_cert_oauth2_model::run_ledger_migrations(&pool)
                .await
                .map_err(|e| AppError::UpstreamError(format!("failed to run migrations: {}", e)))?;
            wazuh_cert_oauth2_model::run_crl_migrations(&pool)
                .await
                .map_err(|e| AppError::UpstreamError(format!("failed to run migrations: {}", e)))?;
            let ledger = Ledger::new(LedgerBackend::Postgres(pool.clone())).await?;
            let crl_backend = CrlBackend::Postgres(pool);
            (ledger, crl_backend)
        }
        _ => {
            info!("using CSV/file storage backend (no DATABASE_URL configured)");
            let ledger = Ledger::new(LedgerBackend::Csv(ledger_path.into())).await?;
            let crl_backend = CrlBackend::File(crl_path.into());
            (ledger, crl_backend)
        }
    };

    let webhook_notifier = webhook_base_url.map(|base_url| {
        crate::shared::webhook_notifier::WebhookNotifier::new(
            http_client.clone(),
            base_url,
            webhook_bearer_token,
        )
    });

    let enrollment_config = wazuh_manager_url
        .as_deref()
        .filter(|url| !url.is_empty())
        .and_then(|manager_url| {
            let address = wazuh_enrollment_address.clone().or_else(|| {
                derive_enrollment_address(manager_url)
            });
            match address {
                Some(address) => Some(EnrollmentConfig {
                    client: WazuhClient::with_tls_options(
                        manager_url.to_string(),
                        wazuh_api_user.clone(),
                        wazuh_api_password.clone(),
                        wazuh_api_token.clone(),
                        wazuh_api_tls_verify,
                        wazuh_api_ca_bundle
                            .as_deref()
                            .map(std::path::PathBuf::from),
                    ),
                    address,
                    port: wazuh_enrollment_port,
                    prefix: wazuh_enrollment_prefix.clone(),
                    ttl_secs: wazuh_enrollment_token_ttl_secs,
                    max_uses: wazuh_enrollment_token_max_uses,
                    embed_ca: wazuh_enrollment_embed_ca,
                }),
                None => {
                    tracing::warn!(
                        "WAZUH_MANAGER_URL is set but WAZUH_ENROLLMENT_ADDRESS is missing and could not be derived; enrollment token endpoint disabled"
                    );
                    None
                }
            }
        });

    rocket::build()
        .manage(http_client.clone())
        .manage(OidcState::new(
            oauth_issuer,
            kc_audiences,
            Duration::from_secs(discovery_ttl_secs),
            Duration::from_secs(jwks_ttl_secs),
            http_client,
        ))
        .manage(CaProvider::new(
            root_ca_path,
            root_ca_key_path,
            Duration::from_secs(ca_cache_ttl_secs),
            crl_dist_url,
        ))
        .manage(ledger)
        .manage(CrlState::new(crl_backend).await?)
        .manage(webhook_notifier)
        .manage(enrollment_config)
        .manage(MultiAgentPolicy::new(multi_agent_roles))
        .attach(CrlEtagFairing)
        .mount("/", routes![health, get_crl])
        .mount(
            "/api",
            routes![
                register_agent,
                create_enrollment_token,
                revoke,
                get_revocations,
                get_all_ledger,
                get_active_ledger,
                get_revoked_ledger,
                get_ledger_by_subject
            ],
        )
        .launch()
        .await
        .map_err(|e| AppError::RocketError(Box::new(e)))?;

    Ok(())
}

fn derive_enrollment_address(manager_url: &str) -> Option<String> {
    url::Url::parse(manager_url)
        .ok()
        .and_then(|u| u.host_str().map(str::to_string))
}

fn non_empty(value: Option<String>) -> Option<String> {
    value
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}
