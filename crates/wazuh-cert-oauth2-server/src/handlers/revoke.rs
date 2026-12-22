use rocket::State;
use rocket::http::Status;
use rocket::serde::json::Json;

use wazuh_cert_oauth2_model::models::revoke_request::RevokeRequest;

use crate::handlers::middle::JwtToken;
use crate::models::ca_config::CaProvider;
use crate::shared::crl::CrlState;
use crate::shared::ledger::Ledger;
use tracing::{debug, error, info, warn};

/// Revoke active enrollment entries (certificates and/or enrollment tokens) by
/// serial or subject, then rebuild the CRL if any certificate was revoked.
#[post("/revoke", format = "application/json", data = "<dto>")]
#[tracing::instrument(skip(_token, dto, crl, ledger, ca))]
pub async fn revoke(
    _token: JwtToken,
    dto: Json<RevokeRequest>,
    crl: &State<CrlState>,
    ledger: &State<Ledger>,
    ca: &State<CaProvider>,
) -> Result<Status, Status> {
    info!("POST /revoke called");
    let RevokeRequest {
        serial_hex,
        subject,
        reason,
    } = dto.into_inner();
    debug!(
        "revoke request params: serial_hex_present={} subject_present={} reason={:?}",
        serial_hex.as_ref().map(|s| !s.is_empty()).unwrap_or(false),
        subject.as_ref().map(|s| !s.is_empty()).unwrap_or(false),
        reason
    );

    if let Some(serial) = serial_hex {
        if serial.trim().is_empty() {
            return Err(Status::BadRequest);
        }
        ledger.mark_revoked(serial, reason).await.map_err(|e| {
            error!("Failed to record revocation: {}", e);
            Status::InternalServerError
        })?;
        rebuild_crl_now(crl, ledger, ca).await?;
        info!("certificate revocation recorded and CRL rebuild triggered");
        return Ok(Status::NoContent);
    }

    if let Some(subj) = subject {
        let entries = ledger.find_by_subject(&subj).await.map_err(|e| {
            error!("Failed to look up subject {}: {}", subj, e);
            Status::InternalServerError
        })?;
        let active_entries: Vec<_> = entries.into_iter().filter(|e| !e.revoked).collect();
        info!(
            subject = %subj,
            "found {} active entries for subject",
            active_entries.len()
        );
        if active_entries.is_empty() {
            return Ok(Status::NoContent);
        }

        let mut cert_revoked = false;
        for entry in active_entries {
            if entry.is_enrollment_token() {
                match entry.token_id {
                    Some(token_id) => {
                        ledger
                            .mark_token_revoked(token_id, reason.clone())
                            .await
                            .map_err(|e| {
                                error!("Failed to record token revocation: {}", e);
                                Status::InternalServerError
                            })?;
                    }
                    None => {
                        warn!(
                            subject = %subj,
                            serial = %entry.serial_hex,
                            "enrollment token ledger entry has no token_id; skipping"
                        );
                    }
                }
            } else {
                ledger
                    .mark_revoked(entry.serial_hex, reason.clone())
                    .await
                    .map_err(|e| {
                        error!("Failed to record revocation: {}", e);
                        Status::InternalServerError
                    })?;
                cert_revoked = true;
            }
        }

        if cert_revoked {
            rebuild_crl_now(crl, ledger, ca).await?;
            info!("revocation recorded and CRL rebuild triggered");
        } else {
            info!("enrollment token revocation recorded; CRL unchanged");
        }
        return Ok(Status::NoContent);
    }

    Err(Status::BadRequest)
}

#[tracing::instrument(skip(crl, ledger, ca))]
async fn rebuild_crl_now(
    crl: &State<CrlState>,
    ledger: &State<Ledger>,
    ca: &State<CaProvider>,
) -> Result<(), Status> {
    let (ca_cert, ca_key) = ca.get().await.map_err(|e| {
        error!("Failed to load CA for CRL rebuild: {}", e);
        Status::InternalServerError
    })?;
    let revs = ledger.revoked_as_revocations().await.map_err(|e| {
        error!("Failed to load revocations for CRL rebuild: {}", e);
        Status::InternalServerError
    })?;
    info!("rebuilding CRL with {} revocations", revs.len());
    crl.request_rebuild(ca_cert, ca_key, revs)
        .await
        .map_err(|e| {
            error!("Failed to rebuild CRL: {}", e);
            Status::InternalServerError
        })
}
