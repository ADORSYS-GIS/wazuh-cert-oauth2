use std::path::Path;
use tokio::fs;
use wazuh_cert_oauth2_model::models::errors::AppResult;

#[cfg(unix)]
use std::os::unix::fs::MetadataExt;

/// Build the Wazuh 5 `<agent><manager><endpoint>` value from token metadata.
///
/// Omitting the slash selects the manager's default prefix (`wazuh-manager`),
/// while an explicit `/` opts out of the default prefix.
pub fn build_endpoint(address: &str, port: Option<u16>, prefix: Option<&str>) -> String {
    let address = address.trim();
    let host = if address.contains(':') && !address.starts_with('[') {
        format!("[{address}]")
    } else {
        address.to_string()
    };
    let mut endpoint = host;
    if let Some(port) = port {
        endpoint.push(':');
        endpoint.push_str(&port.to_string());
    }
    if let Some(prefix) = prefix {
        let prefix = prefix.trim();
        if prefix == "/" {
            endpoint.push('/');
        } else if !prefix.is_empty() {
            endpoint.push('/');
            endpoint.push_str(prefix.trim_matches('/'));
        }
    }
    endpoint
}

/// Update the agent's `ossec.conf` for Wazuh 5 token enrollment.
///
/// Writes an `<agent>` block with `<manager><endpoint>`, `<ssl>` verification
/// and `<enrollment>` identity, and removes any legacy 4.x `<client>` block.
pub async fn configure_agent(
    ossec_conf_path: &str,
    endpoint: &str,
    agent_name: Option<&str>,
    groups: &[String],
) -> AppResult<()> {
    let path = Path::new(ossec_conf_path);
    let contents = fs::read_to_string(path).await?;
    let updated = update_ossec_conf(&contents, endpoint, agent_name, groups);
    write_preserving_metadata(path, &updated).await?;
    Ok(())
}

fn update_ossec_conf(
    contents: &str,
    endpoint: &str,
    agent_name: Option<&str>,
    groups: &[String],
) -> String {
    let mut doc = remove_blocks(contents.to_string(), "client");
    let manager_block = format!(
        "<manager><endpoint>{}</endpoint></manager>",
        escape_xml(endpoint)
    );
    let enrollment_block = build_enrollment_block(agent_name, groups);

    if let Some((start, end)) = find_block(&doc, "agent") {
        let open_end = doc[start..]
            .find('>')
            .map(|i| start + i + 1)
            .unwrap_or(start);
        let close_start = end - "</agent>".len();
        let mut inner = doc[open_end..close_start].to_string();
        inner = upsert_block(&inner, "manager", &manager_block);
        inner = upsert_ssl(&inner);
        inner = upsert_block(&inner, "enrollment", &enrollment_block);
        let new_block = format!("<agent>{inner}</agent>");
        doc = format!("{}{}{}", &doc[..start], new_block, &doc[end..]);
    } else {
        let new_block = format!(
            "  <agent>{manager_block}<ssl><verification_mode>full</verification_mode></ssl>{enrollment_block}</agent>\n"
        );
        if let Some(pos) = doc.rfind("</ossec_config>") {
            doc.insert_str(pos, &new_block);
        } else {
            if !doc.is_empty() && !doc.ends_with('\n') {
                doc.push('\n');
            }
            doc.push_str(&new_block);
        }
    }

    doc
}

fn build_enrollment_block(agent_name: Option<&str>, groups: &[String]) -> String {
    let mut block = String::from("<enrollment><enabled>yes</enabled>");
    if let Some(name) = agent_name {
        block.push_str(&format!("<agent_name>{}</agent_name>", escape_xml(name)));
    }
    if !groups.is_empty() {
        block.push_str(&format!(
            "<groups>{}</groups>",
            escape_xml(&groups.join(","))
        ));
    }
    block.push_str("</enrollment>");
    block
}

fn upsert_block(inner: &str, tag: &str, new_block: &str) -> String {
    if let Some((start, end)) = find_block(inner, tag) {
        format!("{}{}{}", &inner[..start], new_block, &inner[end..])
    } else {
        let mut out = inner.to_string();
        if !out.is_empty() && !out.ends_with('\n') {
            out.push('\n');
        }
        out.push_str("    ");
        out.push_str(new_block);
        out.push('\n');
        out
    }
}

fn upsert_ssl(inner: &str) -> String {
    let verification = "<verification_mode>full</verification_mode>";
    if let Some((start, end)) = find_block(inner, "ssl") {
        let open_end = inner[start..]
            .find('>')
            .map(|i| start + i + 1)
            .unwrap_or(start);
        let close_start = end - "</ssl>".len();
        let ssl_inner = &inner[open_end..close_start];
        let new_ssl_inner = if let Some((vs, ve)) = find_block(ssl_inner, "verification_mode") {
            format!("{}{}{}", &ssl_inner[..vs], verification, &ssl_inner[ve..])
        } else {
            format!("{ssl_inner}{verification}")
        };
        format!(
            "{}<ssl>{}</ssl>{}",
            &inner[..start],
            new_ssl_inner,
            &inner[end..]
        )
    } else {
        let mut out = inner.to_string();
        if !out.is_empty() && !out.ends_with('\n') {
            out.push('\n');
        }
        out.push_str("    <ssl><verification_mode>full</verification_mode></ssl>\n");
        out
    }
}

fn remove_blocks(mut doc: String, tag: &str) -> String {
    while let Some((start, end)) = find_block(&doc, tag) {
        doc.replace_range(start..end, "");
    }
    doc
}

/// Find a `<tag ...>...</tag>` element and return its byte range.
fn find_block(s: &str, tag: &str) -> Option<(usize, usize)> {
    let open_prefix = format!("<{tag}");
    let close = format!("</{tag}>");
    let mut search_from = 0;
    while let Some(rel_start) = s[search_from..].find(&open_prefix) {
        let start = search_from + rel_start;
        let after = start + open_prefix.len();
        let next = s[after..].chars().next();
        match next {
            Some('>') | Some(' ') | Some('\t') | Some('\n') | Some('\r') => {}
            _ => {
                search_from = after;
                continue;
            }
        }
        let gt_rel = s[after..].find('>')?;
        let gt = after + gt_rel;
        if s[start..=gt].ends_with("/>") {
            search_from = gt + 1;
            continue;
        }
        let inner_start = gt + 1;
        let rel_end = s[inner_start..].find(&close)?;
        let end = inner_start + rel_end + close.len();
        return Some((start, end));
    }
    None
}

fn escape_xml(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

async fn write_preserving_metadata(path: &Path, contents: &str) -> AppResult<()> {
    let metadata = fs::metadata(path).await?;
    let tmp = unique_temp_path(path);
    let write = async {
        fs::write(&tmp, contents.as_bytes()).await?;
        fs::set_permissions(&tmp, metadata.permissions()).await?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::chown;
            chown(&tmp, Some(metadata.uid()), Some(metadata.gid()))?;
        }
        fs::rename(&tmp, path).await
    }
    .await;
    if write.is_err() {
        let _ = fs::remove_file(&tmp).await;
    }
    write?;
    Ok(())
}

fn unique_temp_path(path: &Path) -> std::path::PathBuf {
    let mut name = path
        .file_name()
        .map(std::ffi::OsStr::to_os_string)
        .unwrap_or_default();
    name.push(format!(".tmp.{}", rand::random::<u64>()));
    path.with_file_name(name)
}

#[cfg(test)]
mod tests {
    use super::{build_endpoint, configure_agent, update_ossec_conf};

    #[test]
    fn endpoint_uses_default_prefix_when_omitted() {
        assert_eq!(
            build_endpoint("manager.example.com", None, None),
            "manager.example.com"
        );
        assert_eq!(
            build_endpoint("manager.example.com", Some(1517), None),
            "manager.example.com:1517"
        );
    }

    #[test]
    fn endpoint_supports_explicit_prefix_and_opt_out() {
        assert_eq!(
            build_endpoint("manager.example.com", Some(8443), Some("gateway")),
            "manager.example.com:8443/gateway"
        );
        assert_eq!(
            build_endpoint("manager.example.com", None, Some("/")),
            "manager.example.com/"
        );
        assert_eq!(
            build_endpoint("manager.example.com", None, Some("wazuh-manager")),
            "manager.example.com/wazuh-manager"
        );
    }

    #[test]
    fn endpoint_brackets_ipv6_addresses() {
        assert_eq!(
            build_endpoint("2001:db8::1", Some(1517), None),
            "[2001:db8::1]:1517"
        );
        assert_eq!(
            build_endpoint("[2001:db8::1]", Some(1517), None),
            "[2001:db8::1]:1517"
        );
    }

    #[test]
    fn inserts_agent_block_and_removes_legacy_client() {
        let conf = concat!(
            "<ossec_config>\n",
            "  <client>\n",
            "    <server><address>old.example.com</address></server>\n",
            "  </client>\n",
            "  <logging><log_format>plain</log_format></logging>\n",
            "</ossec_config>\n"
        );
        let updated = update_ossec_conf(
            conf,
            "manager.example.com:1517",
            Some("agent-1"),
            &["default".to_string(), "web".to_string()],
        );
        assert!(!updated.contains("<client>"));
        assert!(updated.contains("<agent>"));
        assert!(
            updated.contains("<manager><endpoint>manager.example.com:1517</endpoint></manager>")
        );
        assert!(updated.contains("<ssl><verification_mode>full</verification_mode></ssl>"));
        assert!(updated.contains(
            "<enrollment><enabled>yes</enabled><agent_name>agent-1</agent_name><groups>default,web</groups></enrollment>"
        ));
        assert!(updated.contains("<logging><log_format>plain</log_format></logging>"));
    }

    #[test]
    fn updates_existing_agent_block_preserving_other_settings() {
        let conf = concat!(
            "<ossec_config>\n",
            "  <agent>\n",
            "    <config-profile>web</config-profile>\n",
            "    <manager><endpoint>old.example.com</endpoint></manager>\n",
            "    <ssl><certificate>/etc/client.pem</certificate><key>/etc/client.key</key></ssl>\n",
            "    <enrollment><agent_name>old</agent_name></enrollment>\n",
            "  </agent>\n",
            "</ossec_config>\n"
        );
        let updated = update_ossec_conf(conf, "new.example.com", Some("new-agent"), &[]);
        assert!(updated.contains("<config-profile>web</config-profile>"));
        assert!(updated.contains("<certificate>/etc/client.pem</certificate>"));
        assert!(updated.contains("<key>/etc/client.key</key>"));
        assert!(updated.contains("<manager><endpoint>new.example.com</endpoint></manager>"));
        assert!(updated.contains(
            "<ssl><certificate>/etc/client.pem</certificate><key>/etc/client.key</key><verification_mode>full</verification_mode></ssl>"
        ));
        assert!(updated.contains(
            "<enrollment><enabled>yes</enabled><agent_name>new-agent</agent_name></enrollment>"
        ));
        assert!(!updated.contains("old.example.com"));
    }

    #[test]
    fn replaces_existing_verification_mode() {
        let conf = "<ossec_config><agent><ssl><verification_mode>none</verification_mode></ssl></agent></ossec_config>";
        let updated = update_ossec_conf(conf, "manager.example.com", None, &[]);
        assert!(updated.contains("<verification_mode>full</verification_mode>"));
        assert!(!updated.contains("<verification_mode>none</verification_mode>"));
    }

    #[test]
    fn appends_agent_block_when_no_ossec_config_root() {
        let updated = update_ossec_conf("<agent/>", "manager.example.com", None, &[]);
        assert!(
            updated.contains("<agent><manager><endpoint>manager.example.com</endpoint></manager>")
        );
    }

    #[tokio::test]
    async fn configure_agent_writes_updated_file() {
        let dir = std::env::temp_dir().join(format!(
            "wazuh-ossec-conf-test-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        tokio::fs::create_dir_all(&dir).await.expect("create dir");
        let path = dir.join("ossec.conf");
        tokio::fs::write(&path, "<ossec_config></ossec_config>")
            .await
            .expect("write conf");

        configure_agent(
            path.to_str().expect("utf8 path"),
            "manager.example.com:1517",
            Some("agent-1"),
            &["default".to_string()],
        )
        .await
        .expect("configure should succeed");

        let written = tokio::fs::read_to_string(&path).await.expect("read conf");
        assert!(written.contains("<endpoint>manager.example.com:1517</endpoint>"));
        assert!(written.contains("<agent_name>agent-1</agent_name>"));

        let _ = tokio::fs::remove_dir_all(dir).await;
    }
}
