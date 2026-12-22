use wazuh_cert_oauth2_model::models::claims::Claims;
use wazuh_cert_oauth2_model::services::wazuh::WazuhClient;

/// Server-side configuration for minting Wazuh 5.x enrollment tokens.
#[derive(Clone)]
pub struct EnrollmentConfig {
    pub client: WazuhClient,
    /// Address written into the enrollment token. Must match a SAN in the
    /// manager's enrollment listener certificate (manager rejects mismatches
    /// with error 1768).
    pub address: String,
    pub port: Option<u16>,
    pub prefix: Option<String>,
    pub ttl_secs: u64,
    pub max_uses: u64,
    pub embed_ca: bool,
}

/// Roles allowed to keep multiple active agents/enrollments without the
/// single-agent overwrite policy.
#[derive(Clone, Debug)]
pub struct MultiAgentPolicy {
    pub roles: Vec<String>,
}

impl MultiAgentPolicy {
    pub fn new(roles: Vec<String>) -> Self {
        Self { roles }
    }

    pub fn allows_multiple_agents(&self, claims: &Claims) -> bool {
        claims.has_any_role(&self.roles)
    }
}

#[cfg(test)]
mod tests {
    use super::MultiAgentPolicy;
    use wazuh_cert_oauth2_model::models::claims::{Claims, RealmAccess};

    fn claims_with_roles(roles: Vec<&str>) -> Claims {
        Claims {
            sub: "subject-1".to_string(),
            name: None,
            iss: "https://issuer.example/realms/main".to_string(),
            exp: 9_999_999_999,
            preferred_username: None,
            realm_access: Some(RealmAccess {
                roles: roles.into_iter().map(str::to_string).collect(),
            }),
        }
    }

    #[test]
    fn policy_allows_configured_multi_agent_roles() {
        let policy = MultiAgentPolicy::new(vec![
            "wazuh_admin".to_string(),
            "wazuh_multi_agent".to_string(),
        ]);
        assert!(policy.allows_multiple_agents(&claims_with_roles(vec!["wazuh_multi_agent"])));
        assert!(!policy.allows_multiple_agents(&claims_with_roles(vec!["other"])));
    }

    #[test]
    fn empty_policy_allows_nobody() {
        let policy = MultiAgentPolicy::new(Vec::new());
        assert!(!policy.allows_multiple_agents(&claims_with_roles(vec!["wazuh_admin"])));
    }
}
