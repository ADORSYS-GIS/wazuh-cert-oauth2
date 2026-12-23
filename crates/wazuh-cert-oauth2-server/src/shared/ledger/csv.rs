use super::LedgerEntry;
use super::csv_utils::{escape_csv_field, split_csv_line, unescape_csv_field};
use std::path::PathBuf;
use std::sync::Arc;
use tokio::fs;
use tokio::sync::RwLock;
use wazuh_cert_oauth2_model::models::errors::AppResult;
use wazuh_cert_oauth2_model::models::ledger_entry::ENTRY_TYPE_ENROLLMENT_TOKEN;

const CSV_HEADER: &str = "subject,serial_hex,issued_at_unix,not_after_unix,revoked,revoked_at_unix,reason,issuer,realm,wazuh_agent_name,entry_type,token_id,token_expires_at_unix\n";

pub async fn persist_csv(path: &PathBuf, inner: &Arc<RwLock<Vec<LedgerEntry>>>) -> AppResult<()> {
    let data = inner.read().await.clone();
    let mut out = String::new();
    out.push_str(CSV_HEADER);
    for e in data.iter() {
        let subject = escape_csv_field(&e.subject);
        let serial = escape_csv_field(&e.serial_hex);
        let issued = e.issued_at_unix.to_string();
        let not_after = e.not_after_unix.to_string();
        let revoked = if e.revoked { "true" } else { "false" };
        let revoked_at = e.revoked_at_unix.map(|v| v.to_string()).unwrap_or_default();
        let reason = e.reason.as_deref().unwrap_or("");
        let reason = escape_csv_field(reason);
        let issuer = e.issuer.as_deref().unwrap_or("");
        let issuer = escape_csv_field(issuer);
        let realm = e.realm.as_deref().unwrap_or("");
        let realm = escape_csv_field(realm);
        let agent_name = e.wazuh_agent_name.as_deref().unwrap_or("");
        let agent_name = escape_csv_field(agent_name);
        let entry_type = escape_csv_field(&e.entry_type);
        let token_id = escape_csv_field(e.token_id.as_deref().unwrap_or(""));
        let token_expires = e
            .token_expires_at_unix
            .map(|v| v.to_string())
            .unwrap_or_default();
        out.push_str(&format!(
            "{},{},{},{},{},{},{},{},{},{},{},{},{}\n",
            subject,
            serial,
            issued,
            not_after,
            revoked,
            revoked_at,
            reason,
            issuer,
            realm,
            agent_name,
            entry_type,
            token_id,
            token_expires
        ));
    }

    let tmp = path.with_extension("csv.tmp");
    fs::write(&tmp, out.as_bytes()).await?;
    fs::rename(tmp, path).await?;
    Ok(())
}

pub fn parse_csv(s: &str) -> AppResult<Vec<LedgerEntry>> {
    let mut out = Vec::new();
    for (idx, line) in s.lines().enumerate() {
        if let Some(entry) = parse_csv_line(idx, line) {
            out.push(entry);
        }
    }
    Ok(out)
}

/// Parses a single CSV line into a `LedgerEntry`, skipping the header, blank
/// lines, and malformed rows (fewer than 6 fields).
fn parse_csv_line(idx: usize, line: &str) -> Option<LedgerEntry> {
    if idx == 0 {
        return None;
    }
    let line = line.trim_end();
    if line.is_empty() {
        return None;
    }
    let fields = split_csv_line(line);
    if fields.len() < 6 {
        return None;
    }
    let subject = unescape_csv_field(&fields[0]);
    let issued_at_unix = fields[2].parse::<u64>().unwrap_or_default();
    let default_not_after_unix = LedgerEntry::compute_not_after(issued_at_unix);

    // Detect new format (≥10 fields) which includes not_after_unix at index 3.
    let (not_after_unix, revoked_idx, revoked_at_idx, reason_idx, issuer_idx, realm_idx, agent_idx) =
        if fields.len() >= 10 {
            let raw = fields[3].trim();
            (
                // Only an *empty* field means "missing" → reconstruct from the
                // issuing time. An explicit "0" is the documented sentinel for
                // "no expiry data" (e.g. revoke-stubs) and is preserved as-is.
                if raw.is_empty() {
                    default_not_after_unix
                } else {
                    raw.parse::<u64>().unwrap_or(default_not_after_unix)
                },
                4,
                5,
                6,
                7,
                8,
                9,
            )
        } else {
            // Legacy format: no not_after_unix column. Reconstruct it from the
            // issuing timestamp so old CSV entries remain valid until their
            // certificate expiry window elapses.
            (default_not_after_unix, 3, 4, 5, 6, 7, 8)
        };
    let revoked = matches!(fields[revoked_idx].as_str(), "true" | "TRUE" | "1");
    let revoked_at_unix = if fields[revoked_at_idx].is_empty() {
        None
    } else {
        Some(fields[revoked_at_idx].parse::<u64>().unwrap_or_default())
    };
    let reason = optional_field(&fields, reason_idx);
    // Optional fields for backward compatibility
    let issuer = optional_field(&fields, issuer_idx);
    let realm = optional_field(&fields, realm_idx);
    let wazuh_agent_name = optional_field(&fields, agent_idx);
    let entry_type = optional_field(&fields, 10).unwrap_or_else(|| {
        wazuh_cert_oauth2_model::models::ledger_entry::ENTRY_TYPE_CERT.to_string()
    });
    let token_id = optional_field(&fields, 11);
    let token_expires_at_unix = optional_field(&fields, 12).and_then(|v| v.parse::<u64>().ok());
    let mut serial_hex = unescape_csv_field(&fields[1]);
    if entry_type == ENTRY_TYPE_ENROLLMENT_TOKEN
        && serial_hex.is_empty()
        && let Some(ref id) = token_id
    {
        serial_hex = format!("token:{id}");
    }
    Some(LedgerEntry {
        subject,
        serial_hex,
        issued_at_unix,
        not_after_unix,
        revoked,
        revoked_at_unix,
        reason,
        issuer,
        realm,
        wazuh_agent_name,
        entry_type,
        token_id,
        token_expires_at_unix,
    })
}

/// Reads an optional, possibly-empty CSV field, returning `None` when the field
/// is absent or blank.
fn optional_field(fields: &[String], idx: usize) -> Option<String> {
    if fields.len() > idx {
        let v = unescape_csv_field(&fields[idx]);
        if v.is_empty() { None } else { Some(v) }
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::{parse_csv, persist_csv};
    use crate::shared::ledger::LedgerEntry;
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::time::{SystemTime, UNIX_EPOCH};
    use tokio::fs;
    use tokio::sync::RwLock;
    use wazuh_cert_oauth2_model::models::ledger_entry::CERTIFICATE_VALIDITY_DAYS;

    fn unique_csv_path() -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("time should be monotonic")
            .as_nanos();
        std::env::temp_dir()
            .join(format!("wazuh-ledger-csv-{}", nanos))
            .join("ledger.csv")
    }

    #[test]
    fn parse_csv_supports_legacy_rows_without_issuer_or_realm() {
        let csv = concat!(
            "subject,serial_hex,issued_at_unix,revoked,revoked_at_unix,reason,issuer,realm,wazuh_agent_name\n",
            "user-a,ABC123,100,true,200,manual revoke\n"
        );
        let rows = parse_csv(csv).expect("csv should parse");
        assert_eq!(rows.len(), 1);

        let row = &rows[0];
        assert_eq!(row.subject, "user-a");
        assert_eq!(row.serial_hex, "ABC123");
        assert_eq!(row.issued_at_unix, 100);
        assert_eq!(row.not_after_unix, 100 + CERTIFICATE_VALIDITY_DAYS * 86_400);
        assert!(row.revoked);
        assert_eq!(row.revoked_at_unix, Some(200));
        assert_eq!(row.reason.as_deref(), Some("manual revoke"));
        assert_eq!(row.issuer, None);
        assert_eq!(row.realm, None);
        assert_eq!(row.wazuh_agent_name, None);
    }

    #[test]
    fn parse_csv_unescapes_quoted_fields() {
        let csv = concat!(
            "subject,serial_hex,issued_at_unix,not_after_unix,revoked,revoked_at_unix,reason,issuer,realm,wazuh_agent_name\n",
            "\"user,1\",ABC123,100,9999999999,1,200,\"reason \"\"with quotes\"\"\",https://issuer/realms/dev,dev,DevOps-SRE-123\n"
        );
        let rows = parse_csv(csv).expect("csv should parse");
        assert_eq!(rows.len(), 1);

        let row = &rows[0];
        assert_eq!(row.subject, "user,1");
        assert_eq!(row.not_after_unix, 9999999999);
        assert_eq!(row.reason.as_deref(), Some("reason \"with quotes\""));
        assert_eq!(row.issuer.as_deref(), Some("https://issuer/realms/dev"));
        assert_eq!(row.realm.as_deref(), Some("dev"));
        assert_eq!(row.wazuh_agent_name.as_deref(), Some("DevOps-SRE-123"));
    }

    #[test]
    fn parse_csv_computes_not_after_for_legacy_rows() {
        let csv = concat!(
            "subject,serial_hex,issued_at_unix,revoked,revoked_at_unix,reason,issuer,realm,wazuh_agent_name\n",
            "user-a,ABC123,100,true,200,manual revoke,https://issuer/realms/dev,dev,DevOps-SRE-123\n"
        );
        let rows = parse_csv(csv).expect("csv should parse");
        assert_eq!(rows.len(), 1);

        let row = &rows[0];
        assert_eq!(row.not_after_unix, 100 + CERTIFICATE_VALIDITY_DAYS * 86_400);
        // Verify all legacy fields map correctly (no column shift)
        assert!(row.revoked, "revoked should be true");
        assert_eq!(row.revoked_at_unix, Some(200));
        assert_eq!(row.reason.as_deref(), Some("manual revoke"));
        assert_eq!(row.issuer.as_deref(), Some("https://issuer/realms/dev"));
        assert_eq!(row.realm.as_deref(), Some("dev"));
        assert_eq!(row.wazuh_agent_name.as_deref(), Some("DevOps-SRE-123"));
    }

    #[test]
    fn parse_csv_preserves_explicit_zero_not_after() {
        // An explicit "0" in the new-format not_after_unix column is the
        // documented sentinel for "no expiry data" (e.g. revoke-stubs) and must
        // be preserved, not replaced with a computed default.
        let csv = concat!(
            "subject,serial_hex,issued_at_unix,not_after_unix,revoked,revoked_at_unix,reason,issuer,realm,wazuh_agent_name\n",
            "stub-user,STUB01,0,0,true,200,manual revoke,https://issuer/realms/dev,dev,\n"
        );
        let rows = parse_csv(csv).expect("csv should parse");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].not_after_unix, 0, "explicit 0 must be preserved");
        assert!(rows[0].revoked);
    }

    #[tokio::test]
    async fn persist_csv_round_trips_entries() {
        let path = unique_csv_path();
        let parent = path.parent().expect("path should have parent");
        fs::create_dir_all(parent)
            .await
            .expect("temp dir should be created");

        let id = "AbC_123-xyz0123456789A".to_string();
        let entries = vec![
            LedgerEntry {
                subject: "user-a".to_string(),
                serial_hex: "AA11".to_string(),
                issued_at_unix: 111,
                not_after_unix: 31_622_400,
                revoked: false,
                revoked_at_unix: None,
                reason: None,
                issuer: Some("https://issuer/realms/main".to_string()),
                realm: Some("main".to_string()),
                wazuh_agent_name: Some("DevOps-SRE-main".to_string()),
                entry_type: "cert".to_string(),
                token_id: None,
                token_expires_at_unix: None,
            },
            LedgerEntry {
                subject: "user-b".to_string(),
                serial_hex: format!("token:{id}"),
                issued_at_unix: 222,
                not_after_unix: 0,
                revoked: true,
                revoked_at_unix: Some(333),
                reason: Some("operator request".to_string()),
                issuer: None,
                realm: None,
                wazuh_agent_name: None,
                entry_type: "enrollment_token".to_string(),
                token_id: Some(id),
                token_expires_at_unix: Some(900),
            },
        ];

        let shared = Arc::new(RwLock::new(entries.clone()));
        persist_csv(&path, &shared)
            .await
            .expect("persist should work");

        let written = fs::read_to_string(&path).await.expect("csv should exist");
        let parsed = parse_csv(&written).expect("persisted csv should parse");
        assert_eq!(parsed.len(), entries.len());
        assert_eq!(parsed[0].subject, entries[0].subject);
        assert_eq!(parsed[0].issuer, entries[0].issuer);
        assert_eq!(parsed[0].not_after_unix, 31_622_400);
        assert_eq!(parsed[1].revoked, entries[1].revoked);
        assert_eq!(parsed[1].reason, entries[1].reason);
        assert_eq!(parsed[1].not_after_unix, 0);
        assert!(parsed[1].is_enrollment_token());
        assert_eq!(parsed[1].token_id, entries[1].token_id);
        assert_eq!(parsed[1].token_expires_at_unix, Some(900));
        assert!(parsed[0].is_cert());

        let _ = fs::remove_dir_all(parent).await;
    }

    #[test]
    fn parse_csv_defaults_legacy_rows_to_cert_entry() {
        let csv = concat!(
            "subject,serial_hex,issued_at_unix,not_after_unix,revoked,revoked_at_unix,reason,issuer,realm,wazuh_agent_name\n",
            "user-a,ABC123,100,9999999999,false,,,,,\n"
        );
        let rows = parse_csv(csv).expect("csv should parse");
        assert_eq!(rows.len(), 1);
        assert!(rows[0].is_cert());
        assert_eq!(rows[0].token_id, None);
        assert_eq!(rows[0].token_expires_at_unix, None);
    }
}
