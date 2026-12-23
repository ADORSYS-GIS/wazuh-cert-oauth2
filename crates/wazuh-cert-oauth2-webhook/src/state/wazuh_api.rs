use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};
use tracing::info;
use wazuh_cert_oauth2_model::models::errors::AppResult;
use wazuh_cert_oauth2_model::services::wazuh::WazuhClient;

use crate::state::spool::EvictRequest;

/// Outcome of an eviction attempt — used by the spool processor to decide
/// whether to remove, re-write, or skip the spool file.
#[derive(Debug)]
pub enum EvictionOutcome {
    /// Agent deleted (or not found / no Wazuh configured) — remove spool file.
    Done,
    /// Grace period started — re-write spool file with updated `agent_id` and
    /// `delete_after_unix`. The file is NOT removed.
    Pending(EvictRequest),
}

#[derive(Clone)]
pub struct WazuhApiClient {
    pub(crate) client: WazuhClient,
    pub(crate) grace_seconds: u64,
}

impl WazuhApiClient {
    pub fn new(
        manager_url: String,
        user: Option<String>,
        password: Option<String>,
        static_token: Option<String>,
        grace_seconds: u64,
        tls_verify: bool,
        ca_bundle: Option<PathBuf>,
    ) -> Self {
        Self {
            client: WazuhClient::with_tls_options(
                manager_url,
                user,
                password,
                static_token,
                tls_verify,
                ca_bundle,
            ),
            grace_seconds,
        }
    }

    /// Run the eviction pipeline for a given EvictRequest.
    ///
    /// Instead of blocking the spool processor with `tokio::sleep(grace)`,
    /// this method sets `delete_after_unix` on the request and returns
    /// `EvictionOutcome::Pending`. The spool processor re-writes the file
    /// and skips it until the grace period elapses, allowing other spool
    /// items to be processed in the meantime.
    #[tracing::instrument(skip(self, req), fields(agent_name = %req.wazuh_agent_name.as_deref().unwrap_or(""), subject = %req.subject))]
    pub async fn run_eviction(&self, req: &EvictRequest) -> AppResult<EvictionOutcome> {
        // Step 0: revoke enrollment tokens immediately (before any grace
        // period) so revoked tokens cannot enroll new agents. Idempotent on
        // retries (404 is treated as already revoked).
        for token_id in &req.token_ids {
            self.client.revoke_enrollment_token(token_id).await?;
            info!(
                subject = %req.subject,
                token_id,
                "Enrollment token revoked during eviction"
            );
        }

        let is_auto_rotate = req.reason.to_ascii_lowercase().starts_with("auto-rotate");

        // Step 1: resolve agent (skip if already resolved from a previous cycle).
        // Token-only requests (agent not enrolled yet) are complete after step 0.
        let agent_name = match req.wazuh_agent_name.as_deref() {
            Some(name) => name,
            None => {
                info!(
                    subject = %req.subject,
                    "No Wazuh agent name on eviction request; token revocation complete"
                );
                return Ok(EvictionOutcome::Done);
            }
        };
        let agent_id = match &req.agent_id {
            Some(id) => id.clone(),
            None => match self
                .client
                .find_agent(Some(agent_name), &req.subject)
                .await?
            {
                Some(a) => a.id,
                None => {
                    info!(
                        agent_name = ?req.wazuh_agent_name,
                        subject = %req.subject,
                        "No Wazuh agent found; skipping eviction"
                    );
                    return Ok(EvictionOutcome::Done);
                }
            },
        };

        // Step 2: handle grace period
        if !is_auto_rotate && req.delete_after_unix.is_none() {
            // First time processing — set the grace deadline and return Pending.
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            let delete_after = now + self.grace_seconds;
            info!(
                subject = %req.subject,
                agent_id = %agent_id,
                grace_seconds = self.grace_seconds,
                "Grace period started; eviction will proceed after {} (unix {})",
                delete_after, delete_after
            );
            let mut updated = req.clone();
            updated.agent_id = Some(agent_id);
            updated.delete_after_unix = Some(delete_after);
            // Tokens were already revoked above; avoid re-calling on the due cycle.
            updated.token_ids.clear();
            return Ok(EvictionOutcome::Pending(updated));
        }

        // Step 3: delete agent
        info!(
            subject = %req.subject,
            agent_id = %agent_id,
            "Deleting Wazuh agent from manager"
        );
        self.client
            .execute_delete_agent(&agent_id, &req.subject)
            .await?;

        info!(
            subject = %req.subject,
            agent_id = %agent_id,
            "Eviction complete"
        );
        Ok(EvictionOutcome::Done)
    }
}

#[cfg(test)]
mod tests {
    use super::{EvictionOutcome, WazuhApiClient};
    use crate::state::spool::EvictRequest;
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[tokio::test]
    async fn revokes_tokens_even_when_no_agent_name_is_present() {
        let server = MockServer::start().await;
        Mock::given(method("DELETE"))
            .and(path("/agents/enrollment-tokens/tok-1"))
            .and(header("authorization", "Bearer static"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "data": {"affected_items": ["tok-1"], "total_affected_items": 1}
            })))
            .expect(1)
            .mount(&server)
            .await;

        let client = WazuhApiClient::new(
            server.uri(),
            None,
            None,
            Some("static".to_string()),
            30,
            false,
            None,
        );
        let req = EvictRequest {
            subject: "user-1".to_string(),
            wazuh_agent_name: None,
            reason: "Keycloak event".to_string(),
            triggered_at_unix: 1,
            agent_id: None,
            delete_after_unix: None,
            token_ids: vec!["tok-1".to_string()],
        };

        let outcome = client
            .run_eviction(&req)
            .await
            .expect("eviction should succeed");
        assert!(matches!(outcome, EvictionOutcome::Done));
    }
}
