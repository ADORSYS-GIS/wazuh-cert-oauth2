use std::path::{Path, PathBuf};

/// Default path to the Wazuh 5 enrollment token staged for first-start bootstrap.
pub fn default_enrollment_token_path() -> String {
    let ossec = default_path_to_ossec();
    let path_buf = if cfg!(target_os = "windows") {
        ossec.join("enrollment_token")
    } else {
        ossec.join("etc").join("enrollment_token")
    };
    path_buf.display().to_string()
}

/// Default path to the agent control binary (`wazuh-control`).
pub fn default_path_agent_control() -> String {
    let ossec_path = default_path_to_ossec();
    let path_buf = ossec_path.join("bin").join("wazuh-control");
    path_buf.display().to_string()
}

/// Default path to `ossec.conf`.
pub fn default_path_to_ossec_conf() -> String {
    let ossec_path = default_path_to_ossec();
    let path_buf = if cfg!(target_os = "windows") {
        ossec_path.join("ossec.conf")
    } else {
        ossec_path.join("etc").join("ossec.conf")
    };
    path_buf.display().to_string()
}

/// Default path to the Wazuh installation root.
pub fn default_path_to_ossec() -> PathBuf {
    let base_path = if cfg!(target_os = "macos") {
        "/Library/Ossec"
    } else if cfg!(target_os = "windows") {
        r"C:\Program Files (x86)\ossec-agent"
    } else {
        "/var/ossec"
    };

    Path::new(base_path).to_path_buf()
}

#[cfg(test)]
mod tests {
    use super::{
        default_enrollment_token_path, default_path_agent_control, default_path_to_ossec,
        default_path_to_ossec_conf,
    };

    fn normalize(p: String) -> String {
        p.replace('\\', "/")
    }

    #[test]
    fn default_enrollment_token_path_matches_platform_layout() {
        let base = normalize(default_path_to_ossec().display().to_string());
        let token = normalize(default_enrollment_token_path());
        assert!(token.starts_with(&base));
        if cfg!(target_os = "windows") {
            assert!(token.ends_with("/enrollment_token"));
            assert!(!token.contains("/etc/"));
        } else {
            assert!(token.ends_with("/etc/enrollment_token"));
        }
    }

    #[test]
    fn default_agent_control_path_points_to_wazuh_control() {
        let control = normalize(default_path_agent_control());
        assert!(control.ends_with("/bin/wazuh-control"));
    }

    #[test]
    fn default_ossec_conf_path_matches_platform_layout() {
        let conf = normalize(default_path_to_ossec_conf());
        if cfg!(target_os = "windows") {
            assert!(conf.ends_with("/ossec.conf"));
            assert!(!conf.contains("/etc/"));
        } else {
            assert!(conf.ends_with("/etc/ossec.conf"));
        }
    }
}
