use clap::{Parser, Subcommand};

#[derive(Parser, Debug)]
#[command(
    name = "wazuh-cert-oauth2-server",
    version,
    about = "OAuth2-backed certificate issuance server for Wazuh agents"
)]
pub struct Opt {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand, Debug)]
pub enum Command {
    /// Run the OAuth2 certificate server
    Serve(ServeOpt),
    /// Backfill Wazuh agent names for existing ledger entries
    #[command(name = "backfill-agent-names", alias = "migrate-v1", alias = "migrate")]
    BackfillAgentNames(crate::migrate::v1::opts::MigrateOpt),
    /// One-time import of the CSV ledger into PostgreSQL
    #[command(name = "import-ledger", alias = "migrate-v2")]
    ImportLedger(crate::migrate::v2::opts::MigrateV2Opt),
}

#[derive(Parser, Debug)]
pub struct ServeOpt {
    #[arg(long, env = "OAUTH_ISSUER", required = true, short = 'i')]
    pub oauth_issuer: String,

    #[arg(long, env = "KC_AUDIENCES")]
    pub kc_audiences: Option<String>,

    #[arg(long, env = "ROOT_CA_PATH", required = true, short = 'c')]
    pub root_ca_path: String,

    #[arg(long, env = "ROOT_CA_KEY_PATH", required = true, short = 'k')]
    pub root_ca_key_path: String,

    #[arg(long, env = "DISCOVERY_TTL_SECS", default_value_t = 3600)]
    pub discovery_ttl_secs: u64,

    #[arg(long, env = "JWKS_TTL_SECS", default_value_t = 300)]
    pub jwks_ttl_secs: u64,

    #[arg(long, env = "CA_CACHE_TTL_SECS", default_value_t = 300)]
    pub ca_cache_ttl_secs: u64,

    #[arg(long, env = "CRL_DIST_URL")]
    pub crl_dist_url: Option<String>,

    #[arg(long, env = "CRL_PATH", default_value = "/data/issuing.crl")]
    pub crl_path: String,

    #[arg(long, env = "LEDGER_PATH", default_value = "/data/ledger.csv")]
    pub ledger_path: String,

    /// PostgreSQL connection string. When set, the ledger (and later CRL)
    /// use PostgreSQL as the system of record. When unset, the on-disk CSV
    /// ledger is used as a local-dev / emergency fallback.
    #[arg(long, env = "DATABASE_URL")]
    pub database_url: Option<String>,

    /// Base URL of the webhook service for eviction notifications on auto-rotate override.
    #[arg(long, env = "WEBHOOK_BASE_URL")]
    pub webhook_base_url: Option<String>,

    /// Bearer token used to authenticate eviction requests to the webhook.
    #[arg(long, env = "WEBHOOK_BEARER_TOKEN")]
    pub webhook_bearer_token: Option<String>,

    /// Base URL of the Wazuh Manager API used to mint/revoke enrollment tokens.
    #[arg(long, env = "WAZUH_MANAGER_URL")]
    pub wazuh_manager_url: Option<String>,

    #[arg(long, env = "WAZUH_API_USER")]
    pub wazuh_api_user: Option<String>,

    #[arg(long, env = "WAZUH_API_PASSWORD")]
    pub wazuh_api_password: Option<String>,

    #[arg(long, env = "WAZUH_API_TOKEN")]
    pub wazuh_api_token: Option<String>,

    /// Verify the Wazuh Manager API TLS certificate. Set to false only for
    /// testing or self-signed managers without a configured CA bundle.
    #[arg(long, env = "WAZUH_API_TLS_VERIFY", default_value_t = true)]
    pub wazuh_api_tls_verify: bool,

    /// Path to a PEM CA bundle used to verify the Wazuh Manager API certificate.
    #[arg(long, env = "WAZUH_API_CA_BUNDLE")]
    pub wazuh_api_ca_bundle: Option<String>,

    /// Enrollment address written into minted tokens. Must match a SAN in the
    /// manager's enrollment listener certificate. Defaults to the host part of
    /// `WAZUH_MANAGER_URL` when unset.
    #[arg(long, env = "WAZUH_ENROLLMENT_ADDRESS")]
    pub wazuh_enrollment_address: Option<String>,

    /// Enrollment port written into minted tokens (manager default when unset).
    #[arg(long, env = "WAZUH_ENROLLMENT_PORT")]
    pub wazuh_enrollment_port: Option<u16>,

    /// Enrollment URL prefix written into minted tokens (manager default when unset).
    #[arg(long, env = "WAZUH_ENROLLMENT_PREFIX")]
    pub wazuh_enrollment_prefix: Option<String>,

    /// Enrollment token lifetime in seconds (default 10 minutes).
    #[arg(long, env = "WAZUH_ENROLLMENT_TOKEN_TTL_SECS", default_value_t = 600)]
    pub wazuh_enrollment_token_ttl_secs: u64,

    /// Maximum enrollments allowed per token (1 for service-account tokens).
    #[arg(long, env = "WAZUH_ENROLLMENT_TOKEN_MAX_USES", default_value_t = 1)]
    pub wazuh_enrollment_token_max_uses: u64,

    /// Embed the manager CA certificate in the token instead of pinning it.
    /// Keep false to avoid bloating the manager's bounded token store.
    #[arg(long, env = "WAZUH_ENROLLMENT_EMBED_CA", default_value_t = false)]
    pub wazuh_enrollment_embed_ca: bool,

    /// Comma-separated OAuth realm roles allowed to keep multiple active
    /// agents/enrollments without the single-agent overwrite policy.
    #[arg(
        long,
        env = "WAZUH_MULTI_AGENT_ROLES",
        default_value = "wazuh_admin,wazuh_multi_agent"
    )]
    pub wazuh_multi_agent_roles: String,
}
