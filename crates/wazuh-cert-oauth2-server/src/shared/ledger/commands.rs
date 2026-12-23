// Commands for the ledger worker loop

use wazuh_cert_oauth2_model::models::errors::AppResult;

pub(super) enum Command {
    RecordIssued {
        subject: String,
        serial_hex: String,
        issued_at_unix: u64,
        issuer: Option<String>,
        realm: Option<String>,
        wazuh_agent_name: Option<String>,
        respond_to: tokio::sync::oneshot::Sender<AppResult<()>>,
    },
    MarkRevoked {
        serial_hex: String,
        reason: Option<String>,
        revoked_at_unix: u64,
        respond_to: tokio::sync::oneshot::Sender<AppResult<()>>,
    },
    RecordTokenIssued {
        subject: String,
        token_id: String,
        issued_at_unix: u64,
        token_expires_at_unix: Option<u64>,
        issuer: Option<String>,
        realm: Option<String>,
        wazuh_agent_name: Option<String>,
        respond_to: tokio::sync::oneshot::Sender<AppResult<()>>,
    },
    MarkTokenRevoked {
        token_id: String,
        reason: Option<String>,
        revoked_at_unix: u64,
        respond_to: tokio::sync::oneshot::Sender<AppResult<()>>,
    },
    CheckAndRevokeActive {
        subject: String,
        overwrite: bool,
        revoked_at_unix: u64,
        respond_to: tokio::sync::oneshot::Sender<AppResult<Option<Vec<String>>>>,
    },
}
