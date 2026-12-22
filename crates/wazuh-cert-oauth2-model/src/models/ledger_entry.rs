use serde::{Deserialize, Serialize};

/// Default certificate validity period in days, used for `not_after_unix`
/// computation when recording issued certificates.
pub const CERTIFICATE_VALIDITY_DAYS: u64 = 365;

/// Ledger entry type for X.509 certificates issued by the legacy 4.x flow.
pub const ENTRY_TYPE_CERT: &str = "cert";

/// Ledger entry type for Wazuh 5.x enrollment tokens.
pub const ENTRY_TYPE_ENROLLMENT_TOKEN: &str = "enrollment_token";

fn default_entry_type() -> String {
    ENTRY_TYPE_CERT.to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LedgerEntry {
    pub subject: String,
    pub serial_hex: String,
    pub issued_at_unix: u64,
    #[serde(default)]
    pub not_after_unix: u64,
    pub revoked: bool,
    #[serde(default)]
    pub revoked_at_unix: Option<u64>,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub issuer: Option<String>,
    #[serde(default)]
    pub realm: Option<String>,
    #[serde(default)]
    pub wazuh_agent_name: Option<String>,
    /// Entry kind: `cert` (legacy 4.x certificate) or `enrollment_token`
    /// (Wazuh 5.x enrollment token). Legacy entries default to `cert`.
    #[serde(default = "default_entry_type")]
    pub entry_type: String,
    /// Manager-side enrollment token identifier (case-sensitive), for
    /// `enrollment_token` entries only.
    #[serde(default)]
    pub token_id: Option<String>,
    /// Expiry of the enrollment token itself (informational; token entries
    /// remain active in the ledger until revoked/replaced).
    #[serde(default)]
    pub token_expires_at_unix: Option<u64>,
}

impl LedgerEntry {
    /// Compute the certificate expiry timestamp from its issuing time.
    pub fn compute_not_after(issued_at_unix: u64) -> u64 {
        issued_at_unix.saturating_add(CERTIFICATE_VALIDITY_DAYS.saturating_mul(86_400))
    }

    /// Whether this entry represents a legacy certificate.
    pub fn is_cert(&self) -> bool {
        self.entry_type == ENTRY_TYPE_CERT
    }

    /// Whether this entry represents a Wazuh 5 enrollment token.
    pub fn is_enrollment_token(&self) -> bool {
        self.entry_type == ENTRY_TYPE_ENROLLMENT_TOKEN
    }

    /// Returns `true` if the entry is expired relative to `now`.
    ///
    /// Certificate entries use `not_after_unix`; a zero value (legacy entries
    /// without expiry data) is treated as *not* expired to avoid breaking
    /// existing deployments. Enrollment-token entries remain active until
    /// revoked or replaced (the short token TTL only limits enrollments, not
    /// the ledger's active record).
    pub fn is_expired_at(&self, now: u64) -> bool {
        if self.is_enrollment_token() {
            return false;
        }
        self.not_after_unix > 0 && now >= self.not_after_unix
    }
}

#[cfg(test)]
mod tests {
    use super::{ENTRY_TYPE_CERT, ENTRY_TYPE_ENROLLMENT_TOKEN, LedgerEntry};

    fn cert_entry() -> LedgerEntry {
        LedgerEntry {
            subject: "user-1".to_string(),
            serial_hex: "ABCD".to_string(),
            issued_at_unix: 100,
            not_after_unix: 200,
            revoked: false,
            revoked_at_unix: None,
            reason: None,
            issuer: None,
            realm: None,
            wazuh_agent_name: None,
            entry_type: ENTRY_TYPE_CERT.to_string(),
            token_id: None,
            token_expires_at_unix: None,
        }
    }

    #[test]
    fn legacy_json_defaults_to_cert_entry() {
        let json = r#"{
            "subject":"u","serial_hex":"AA","issued_at_unix":1,"revoked":false
        }"#;
        let entry: LedgerEntry = serde_json::from_str(json).expect("parse");
        assert!(entry.is_cert());
        assert_eq!(entry.entry_type, ENTRY_TYPE_CERT);
        assert_eq!(entry.token_id, None);
        assert_eq!(entry.token_expires_at_unix, None);
    }

    #[test]
    fn cert_expiry_uses_not_after() {
        let mut entry = cert_entry();
        assert!(!entry.is_expired_at(199));
        assert!(entry.is_expired_at(200));
        entry.not_after_unix = 0;
        assert!(!entry.is_expired_at(u64::MAX));
    }

    #[test]
    fn token_entry_is_never_expired_by_ttl() {
        let mut entry = cert_entry();
        entry.entry_type = ENTRY_TYPE_ENROLLMENT_TOKEN.to_string();
        entry.token_id = Some("token-id".to_string());
        entry.not_after_unix = 0;
        assert!(!entry.is_expired_at(u64::MAX));
    }
}
