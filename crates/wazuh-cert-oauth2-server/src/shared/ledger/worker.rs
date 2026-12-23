use super::LedgerEntry;
use super::csv::persist_csv;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::{RwLock, mpsc};
use wazuh_cert_oauth2_model::models::errors::AppResult;
use wazuh_cert_oauth2_model::models::ledger_entry::{ENTRY_TYPE_CERT, ENTRY_TYPE_ENROLLMENT_TOKEN};

// Re-export to preserve worker::Command and worker::load_entries API
pub(super) use super::commands::Command;
pub(super) use super::loader::load_entries;

pub fn spawn_ledger_worker(
    inner: Arc<RwLock<Vec<LedgerEntry>>>,
    path: PathBuf,
    mut rx: mpsc::Receiver<Command>,
) {
    tokio::spawn(async move { ledger_worker(inner, path, &mut rx).await });
}

async fn ledger_worker(
    inner: Arc<RwLock<Vec<LedgerEntry>>>,
    path: PathBuf,
    rx: &mut mpsc::Receiver<Command>,
) {
    while let Some(cmd) = rx.recv().await {
        match cmd {
            Command::RecordIssued {
                subject,
                serial_hex,
                issued_at_unix,
                issuer,
                realm,
                wazuh_agent_name,
                respond_to,
            } => {
                let res = apply_record_issued(
                    &inner,
                    &path,
                    subject,
                    serial_hex,
                    issued_at_unix,
                    issuer,
                    realm,
                    wazuh_agent_name,
                )
                .await;
                let _ = respond_to.send(res);
            }
            Command::MarkRevoked {
                serial_hex,
                reason,
                revoked_at_unix,
                respond_to,
            } => {
                let res =
                    apply_mark_revoked(&inner, &path, serial_hex, reason, revoked_at_unix).await;
                let _ = respond_to.send(res);
            }
            Command::RecordTokenIssued {
                subject,
                token_id,
                issued_at_unix,
                token_expires_at_unix,
                issuer,
                realm,
                wazuh_agent_name,
                respond_to,
            } => {
                let res = apply_record_token_issued(
                    &inner,
                    &path,
                    subject,
                    token_id,
                    issued_at_unix,
                    token_expires_at_unix,
                    issuer,
                    realm,
                    wazuh_agent_name,
                )
                .await;
                let _ = respond_to.send(res);
            }
            Command::MarkTokenRevoked {
                token_id,
                reason,
                revoked_at_unix,
                respond_to,
            } => {
                let res =
                    apply_mark_token_revoked(&inner, &path, token_id, reason, revoked_at_unix)
                        .await;
                let _ = respond_to.send(res);
            }
            Command::CheckAndRevokeActive {
                subject,
                overwrite,
                revoked_at_unix,
                respond_to,
            } => {
                let res: AppResult<Option<Vec<String>>> = apply_check_and_revoke_active(
                    &inner,
                    &path,
                    &subject,
                    overwrite,
                    revoked_at_unix,
                )
                .await;
                let _ = respond_to.send(res);
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn apply_record_issued(
    inner: &Arc<RwLock<Vec<LedgerEntry>>>,
    path: &PathBuf,
    subject: String,
    serial_hex: String,
    issued_at_unix: u64,
    issuer: Option<String>,
    realm: Option<String>,
    wazuh_agent_name: Option<String>,
) -> AppResult<()> {
    let not_after_unix = LedgerEntry::compute_not_after(issued_at_unix);
    {
        let mut guard = inner.write().await;
        guard.push(LedgerEntry {
            subject,
            serial_hex,
            issued_at_unix,
            not_after_unix,
            revoked: false,
            revoked_at_unix: None,
            reason: None,
            issuer,
            realm,
            wazuh_agent_name,
            entry_type: ENTRY_TYPE_CERT.to_string(),
            token_id: None,
            token_expires_at_unix: None,
        });
    }
    persist_csv(path, inner).await
}

#[allow(clippy::too_many_arguments)]
async fn apply_record_token_issued(
    inner: &Arc<RwLock<Vec<LedgerEntry>>>,
    path: &PathBuf,
    subject: String,
    token_id: String,
    issued_at_unix: u64,
    token_expires_at_unix: Option<u64>,
    issuer: Option<String>,
    realm: Option<String>,
    wazuh_agent_name: Option<String>,
) -> AppResult<()> {
    {
        let mut guard = inner.write().await;
        guard.push(LedgerEntry {
            subject,
            serial_hex: format!("token:{token_id}"),
            issued_at_unix,
            not_after_unix: 0,
            revoked: false,
            revoked_at_unix: None,
            reason: None,
            issuer,
            realm,
            wazuh_agent_name,
            entry_type: ENTRY_TYPE_ENROLLMENT_TOKEN.to_string(),
            token_id: Some(token_id),
            token_expires_at_unix,
        });
    }
    persist_csv(path, inner).await
}

async fn apply_mark_token_revoked(
    inner: &Arc<RwLock<Vec<LedgerEntry>>>,
    path: &PathBuf,
    token_id: String,
    reason: Option<String>,
    revoked_at_unix: u64,
) -> AppResult<()> {
    {
        let mut guard = inner.write().await;
        if let Some(entry) = guard.iter_mut().rev().find(|e| {
            e.entry_type == ENTRY_TYPE_ENROLLMENT_TOKEN
                && e.token_id.as_deref() == Some(token_id.as_str())
        }) {
            if !entry.revoked {
                entry.revoked = true;
                entry.revoked_at_unix = Some(revoked_at_unix);
                entry.reason = reason.clone();
            }
        } else {
            guard.push(LedgerEntry {
                subject: String::new(),
                serial_hex: format!("token:{token_id}"),
                issued_at_unix: 0,
                not_after_unix: 0,
                revoked: true,
                revoked_at_unix: Some(revoked_at_unix),
                reason: reason.clone(),
                issuer: None,
                realm: None,
                wazuh_agent_name: None,
                entry_type: ENTRY_TYPE_ENROLLMENT_TOKEN.to_string(),
                token_id: Some(token_id),
                token_expires_at_unix: None,
            });
        }
    }
    persist_csv(path, inner).await
}

async fn apply_mark_revoked(
    inner: &Arc<RwLock<Vec<LedgerEntry>>>,
    path: &PathBuf,
    serial_hex: String,
    reason: Option<String>,
    revoked_at_unix: u64,
) -> AppResult<()> {
    {
        let mut guard = inner.write().await;
        if let Some(entry) = guard
            .iter_mut()
            .rev()
            .find(|e| e.is_cert() && e.serial_hex.eq_ignore_ascii_case(&serial_hex))
        {
            if !entry.revoked {
                entry.revoked = true;
                entry.revoked_at_unix = Some(revoked_at_unix);
                entry.reason = reason.clone();
            }
        } else {
            guard.push(LedgerEntry {
                subject: String::new(),
                serial_hex,
                issued_at_unix: 0,
                not_after_unix: 0,
                revoked: true,
                revoked_at_unix: Some(revoked_at_unix),
                reason: reason.clone(),
                issuer: None,
                realm: None,
                wazuh_agent_name: None,
                entry_type: ENTRY_TYPE_CERT.to_string(),
                token_id: None,
                token_expires_at_unix: None,
            });
        }
    }
    persist_csv(path, inner).await
}

async fn apply_check_and_revoke_active(
    inner: &Arc<RwLock<Vec<LedgerEntry>>>,
    path: &PathBuf,
    subject: &str,
    overwrite: bool,
    revoked_at_unix: u64,
) -> AppResult<Option<Vec<String>>> {
    use wazuh_cert_oauth2_model::models::errors::AppError;

    let mut guard = inner.write().await;

    // Expired certificates are not considered "active" — they no longer block
    // re-enrollment (issue #316).
    let now = wazuh_cert_oauth2_model::models::now_unix();
    let has_active = guard
        .iter()
        .any(|e| e.is_cert() && e.subject == subject && !e.revoked && !e.is_expired_at(now));
    if !has_active {
        return Ok(None);
    }

    if !overwrite {
        return Err(AppError::Conflict(
            "User already has an active certificate. Use the --overwrite flag to re-enroll and replace it.".to_string(),
        ));
    }

    let mut old_agent_names = Vec::new();
    // Revoke only the active (non-expired) certificate entries for the subject.
    for entry in guard
        .iter_mut()
        .filter(|e| e.is_cert() && e.subject == subject && !e.revoked && !e.is_expired_at(now))
    {
        entry.revoked = true;
        entry.revoked_at_unix = Some(revoked_at_unix);
        entry.reason = Some("auto-rotate (one cert per user)".to_string());
        if let Some(ref name) = entry.wazuh_agent_name {
            old_agent_names.push(name.clone());
        }
    }
    drop(guard);

    persist_csv(path, inner).await?;
    Ok(Some(old_agent_names))
}
