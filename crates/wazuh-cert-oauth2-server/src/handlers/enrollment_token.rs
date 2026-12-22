use rocket::State;
use rocket::serde::json::Json;
use tracing::{debug, error, info, warn};
use wazuh_cert_oauth2_model::models::enrollment_token::{
    EnrollmentTokenRequest, EnrollmentTokenResponse,
};
use wazuh_cert_oauth2_model::models::errors::{AppError, AppResult};
use wazuh_cert_oauth2_model::models::ledger_entry::LedgerEntry;
use wazuh_cert_oauth2_model::models::now_unix;
use wazuh_cert_oauth2_model::services::wazuh::CreateEnrollmentTokenParams;

use crate::handlers::middle::JwtToken;
use crate::models::ca_config::CaProvider;
use crate::models::enrollment_config::{EnrollmentConfig, MultiAgentPolicy};
use crate::shared::certs::{extract_realm_from_issuer, validate_agent_name};
use crate::shared::crl::CrlState;
use crate::shared::ledger::Ledger;
use crate::shared::webhook_notifier::WebhookNotifier;

const REPLACED_REASON: &str = "replaced by new enrollment token";
const COMPENSATION_REASON: &str = "compensation: replacement failed";

/// Mint a Wazuh 5.x enrollment token for the authenticated subject.
///
/// Single-agent subjects may hold one active enrollment at a time; replacing
/// it requires `overwrite: true` and revokes the previous manager token(s) and
/// ledger entry/entries first. Subjects holding a configured multi-agent role
/// may keep multiple active enrollments.
#[post("/enrollment-token", format = "application/json", data = "<dto>")]
#[tracing::instrument(skip(token, dto, enrollment, ledger, policy, ca, crl, webhook), fields(sub = %token.claims.sub))]
#[allow(clippy::too_many_arguments)]
pub async fn create_enrollment_token(
    token: JwtToken,
    dto: Json<EnrollmentTokenRequest>,
    enrollment: &State<Option<EnrollmentConfig>>,
    ledger: &State<Ledger>,
    policy: &State<MultiAgentPolicy>,
    ca: &State<CaProvider>,
    crl: &State<CrlState>,
    webhook: &State<Option<WebhookNotifier>>,
) -> Result<Json<EnrollmentTokenResponse>, AppError> {
    let dto = dto.into_inner();
    let config = enrollment.inner().as_ref().ok_or_else(|| {
        AppError::UpstreamError(
            "Enrollment token issuance is not configured (set WAZUH_MANAGER_URL and WAZUH_ENROLLMENT_ADDRESS)"
                .to_string(),
        )
    })?;

    if let Some(ref name) = dto.wazuh_agent_name {
        validate_agent_name(name)?;
    }
    let groups = validate_groups(dto.groups.clone().unwrap_or_default())?;

    let subject = token.claims.sub.clone();
    let multi_agent = policy.allows_multiple_agents(&token.claims);
    let now = now_unix();

    let entries = ledger.find_by_subject(&subject).await?;
    let active: Vec<LedgerEntry> = entries
        .into_iter()
        .filter(|e| !e.revoked && !e.is_expired_at(now))
        .collect();

    let replacing = !multi_agent && !active.is_empty();
    if replacing && dto.overwrite != Some(true) {
        return Err(AppError::Conflict(
            "Subject already has an active enrollment. Use overwrite=true to revoke and replace it."
                .to_string(),
        ));
    }

    debug!(
        subject = %subject,
        active_entries = active.len(),
        multi_agent,
        replacing,
        "resolved enrollment token policy"
    );

    let mut old_agent_names: Vec<String> = Vec::new();
    let mut revoked_legacy_cert = false;

    if replacing {
        // Revoke old manager-side tokens before minting the replacement so a
        // stale token cannot enroll after the replacement starts.
        for entry in &active {
            if let Some(name) = &entry.wazuh_agent_name
                && !old_agent_names.contains(name)
            {
                old_agent_names.push(name.clone());
            }
            if entry.is_enrollment_token()
                && let Some(token_id) = &entry.token_id
            {
                config
                    .client
                    .revoke_enrollment_token(token_id)
                    .await
                    .map_err(|e| {
                        error!(token_id = %token_id, subject = %subject, error = %e, "Failed to revoke old enrollment token");
                        e
                    })?;
            }
        }
    }

    let description = build_description(&subject, dto.wazuh_agent_name.as_deref());
    let created = config
        .client
        .create_enrollment_token(CreateEnrollmentTokenParams {
            address: config.address.clone(),
            port: config.port,
            prefix: config.prefix.clone(),
            ttl_secs: Some(config.ttl_secs),
            max_uses: Some(config.max_uses),
            description: Some(description),
            embed_ca: Some(config.embed_ca),
        })
        .await?;

    let expires_unix = chrono::DateTime::parse_from_rfc3339(&created.expires)
        .ok()
        .map(|dt| dt.timestamp().max(0) as u64);
    let realm = extract_realm_from_issuer(&token.claims.iss);

    if let Err(e) = ledger
        .record_token_issued(
            subject.clone(),
            created.id.clone(),
            expires_unix,
            Some(token.claims.iss.clone()),
            realm,
            dto.wazuh_agent_name.clone(),
        )
        .await
    {
        error!(
            token_id = %created.id,
            subject = %subject,
            error = %e,
            "Failed to record enrollment token in ledger; revoking newly minted token"
        );
        compensate_new_token(config, ledger.inner(), &created.id, COMPENSATION_REASON).await;
        return Err(e);
    }

    if replacing {
        let mut old_mark_error: Option<AppError> = None;
        for entry in &active {
            if entry.is_enrollment_token() {
                if let Some(token_id) = &entry.token_id
                    && let Err(e) = ledger
                        .mark_token_revoked(token_id.clone(), Some(REPLACED_REASON.to_string()))
                        .await
                {
                    error!(token_id = %token_id, subject = %subject, error = %e, "Failed to mark old enrollment token revoked");
                    old_mark_error = Some(e);
                    break;
                }
            } else if entry.is_cert() {
                if let Err(e) = ledger
                    .mark_revoked(entry.serial_hex.clone(), Some(REPLACED_REASON.to_string()))
                    .await
                {
                    error!(serial = %entry.serial_hex, subject = %subject, error = %e, "Failed to mark legacy certificate revoked");
                    old_mark_error = Some(e);
                    break;
                }
                revoked_legacy_cert = true;
            }
        }

        if let Some(e) = old_mark_error {
            if revoked_legacy_cert
                && let Err(re) = rebuild_crl_after_legacy_cert_revocation(
                    ca.inner(),
                    crl.inner(),
                    ledger.inner(),
                )
                .await
            {
                warn!(subject = %subject, error = %re, "Failed to rebuild CRL after partial legacy certificate revocation");
            }
            // Do not hand the client a token we could not consistently track:
            // revoke and mark the new entry so a retry can replace cleanly.
            compensate_new_token(config, ledger.inner(), &created.id, COMPENSATION_REASON).await;
            return Err(e);
        }

        if revoked_legacy_cert
            && let Err(e) =
                rebuild_crl_after_legacy_cert_revocation(ca.inner(), crl.inner(), ledger.inner())
                    .await
        {
            warn!(subject = %subject, error = %e, "Failed to rebuild CRL after revoking legacy certificate");
        }

        if let Some(notifier) = webhook.inner().as_ref() {
            notifier.notify_evict(&subject, old_agent_names).await;
        }
    }

    info!(
        subject = %subject,
        token_id = %created.id,
        "Enrollment token issued"
    );

    Ok(Json(EnrollmentTokenResponse {
        token: created.token,
        id: created.id,
        address: created.address,
        port: config.port,
        prefix: config.prefix.clone(),
        expires: Some(created.expires),
        expires_unix,
        pin_hex: created.pin_hex,
        wazuh_agent_name: dto.wazuh_agent_name,
        groups,
    }))
}

async fn compensate_new_token(
    config: &EnrollmentConfig,
    ledger: &Ledger,
    token_id: &str,
    reason: &str,
) {
    if let Err(e) = config.client.revoke_enrollment_token(token_id).await {
        error!(token_id, error = %e, "Failed to revoke newly minted token during compensation");
    }
    if let Err(e) = ledger
        .mark_token_revoked(token_id.to_string(), Some(reason.to_string()))
        .await
    {
        error!(token_id, error = %e, "Failed to mark compensated token revoked in ledger");
    }
}

async fn rebuild_crl_after_legacy_cert_revocation(
    ca: &CaProvider,
    crl: &CrlState,
    ledger: &Ledger,
) -> AppResult<()> {
    let (ca_cert, ca_key) = ca.get().await?;
    let revs = ledger.revoked_as_revocations().await?;
    crl.request_rebuild(ca_cert, ca_key, revs).await
}

fn validate_groups(groups: Vec<String>) -> AppResult<Vec<String>> {
    let mut out = Vec::new();
    for group in groups {
        let group = group.trim().to_string();
        if group.is_empty() {
            return Err(AppError::ValidationError(
                "agent group must not be empty".to_string(),
            ));
        }
        if group.len() > 128 {
            return Err(AppError::ValidationError(
                "agent group must not exceed 128 characters".to_string(),
            ));
        }
        if !group
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        {
            return Err(AppError::ValidationError(format!(
                "agent group contains invalid characters: {group}"
            )));
        }
        if !out.contains(&group) {
            out.push(group);
        }
    }
    Ok(out)
}

fn build_description(subject: &str, agent_name: Option<&str>) -> String {
    let raw = match agent_name {
        Some(name) => format!("agent:{name} subject:{subject}"),
        None => format!("subject:{subject}"),
    };
    let sanitized: String = raw
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':'))
        .take(256)
        .collect();
    if sanitized.is_empty() {
        "wazuh-agent".to_string()
    } else {
        sanitized
    }
}

#[cfg(test)]
mod tests {
    use super::{build_description, validate_groups};

    #[test]
    fn groups_are_validated_and_deduplicated() {
        let groups = validate_groups(vec![
            "default".to_string(),
            " web ".to_string(),
            "default".to_string(),
        ])
        .expect("groups should validate");
        assert_eq!(groups, vec!["default".to_string(), "web".to_string()]);
    }

    #[test]
    fn invalid_groups_are_rejected() {
        assert!(validate_groups(vec!["".to_string()]).is_err());
        assert!(validate_groups(vec!["bad group".to_string()]).is_err());
        assert!(validate_groups(vec!["bad/group".to_string()]).is_err());
        assert!(validate_groups(vec!["a".repeat(129)]).is_err());
    }

    #[test]
    fn description_is_sanitized_and_bounded() {
        let desc = build_description("user-1", Some("agent 1\nbad"));
        assert_eq!(desc, "agent:agent1badsubject:user-1");
        assert!(build_description(&"x".repeat(500), None).len() <= 256);
    }
}
