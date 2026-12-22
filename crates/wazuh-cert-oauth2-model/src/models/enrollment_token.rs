use serde::{Deserialize, Serialize};

/// Request to mint a Wazuh 5 enrollment token for the authenticated subject.
///
/// The manager address/port/prefix and token policy (TTL, max uses, embed CA)
/// are configured server-side; clients only supply the agent metadata that
/// belongs in the agent's `<enrollment>` configuration.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct EnrollmentTokenRequest {
    /// Replace an existing active enrollment (certificate and/or token) for
    /// the subject. Required for single-agent subjects.
    #[serde(default)]
    pub overwrite: Option<bool>,
    /// Agent name written into `<enrollment><agent_name>` on the client.
    #[serde(default)]
    pub wazuh_agent_name: Option<String>,
    /// Agent groups written into `<enrollment><groups>` on the client.
    #[serde(default)]
    pub groups: Option<Vec<String>>,
}

/// Response returned by `POST /api/enrollment-token`.
///
/// The `token` text is returned exactly once by the manager and is never
/// listed again; the client must persist it with `0600` permissions.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EnrollmentTokenResponse {
    pub token: String,
    /// Manager-side token identifier (22 base64url chars, case-sensitive).
    pub id: String,
    /// Manager enrollment address (must match the listener certificate SAN).
    pub address: String,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub prefix: Option<String>,
    /// Manager-reported expiry (RFC 3339 timestamp), when available.
    #[serde(default)]
    pub expires: Option<String>,
    /// Manager-reported expiry converted to Unix seconds, when available.
    #[serde(default)]
    pub expires_unix: Option<u64>,
    #[serde(default)]
    pub pin_hex: Option<String>,
    #[serde(default)]
    pub wazuh_agent_name: Option<String>,
    #[serde(default)]
    pub groups: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::{EnrollmentTokenRequest, EnrollmentTokenResponse};

    #[test]
    fn request_defaults_overwrite_and_metadata() {
        let req: EnrollmentTokenRequest =
            serde_json::from_str("{}").expect("empty request should parse");
        assert_eq!(req.overwrite, None);
        assert_eq!(req.wazuh_agent_name, None);
        assert_eq!(req.groups, None);
    }

    #[test]
    fn request_round_trips() {
        let req = EnrollmentTokenRequest {
            overwrite: Some(true),
            wazuh_agent_name: Some("agent-1".to_string()),
            groups: Some(vec!["default".to_string(), "web".to_string()]),
        };
        let json = serde_json::to_string(&req).expect("serialize");
        let parsed: EnrollmentTokenRequest = serde_json::from_str(&json).expect("parse");
        assert_eq!(parsed, req);
    }

    #[test]
    fn response_round_trips_with_optional_fields() {
        let resp = EnrollmentTokenResponse {
            token: "token-text".to_string(),
            id: "AAECAwQFBgcICQoLDA0ODw".to_string(),
            address: "wazuh-manager.example.com".to_string(),
            port: Some(1517),
            prefix: None,
            expires: Some("2026-09-09T05:12:40+00:00".to_string()),
            expires_unix: Some(1_788_000_000),
            pin_hex: Some("abcd".to_string()),
            wazuh_agent_name: Some("agent-1".to_string()),
            groups: vec!["default".to_string()],
        };
        let json = serde_json::to_string(&resp).expect("serialize");
        let parsed: EnrollmentTokenResponse = serde_json::from_str(&json).expect("parse");
        assert_eq!(parsed, resp);
    }
}
