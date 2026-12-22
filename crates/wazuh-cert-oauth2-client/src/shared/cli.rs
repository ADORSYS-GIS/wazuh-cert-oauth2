use crate::shared::path::{default_enrollment_token_path, default_path_to_ossec_conf};
use clap::ArgAction;
use clap::Parser;

#[derive(Parser, Debug)]
#[command(
    version,
    name = "Wazuh Cert Auth CLI",
    about = "Wazuh Certificate Authority",
    long_about = "Installs and configures Wazuh Certificate Authority"
)]
pub enum Opt {
    #[command(about = "Configure OAuth2 for Wazuh")]
    OAuth2 {
        #[arg(
            env,
            long,
            default_value = "https://login.wazuh.adorsys.team/realms/adorsys"
        )]
        issuer: String,

        #[arg(env, long, short = 'a', default_value = "account")]
        audience: String,

        #[arg(env, long, short = 'i', default_value = "adorsys-machine-client")]
        client_id: String,

        #[arg(env, long, short = 's')]
        client_secret: Option<String>,

        #[arg(
            env,
            long,
            short = 'e',
            default_value = "https://cert.wazuh.adorsys.team/api/enrollment-token"
        )]
        endpoint: String,

        #[arg(env, long, default_value_t = false, action = ArgAction::Set)]
        is_service_account: bool,

        #[arg(env, long, default_value_t = default_enrollment_token_path())]
        enrollment_token_path: String,

        #[arg(env, long, default_value_t = default_path_to_ossec_conf())]
        ossec_conf_path: String,

        /// Comma-separated agent groups written into `<enrollment><groups>`.
        #[arg(env, long, default_value = "")]
        agent_groups: String,

        #[arg(env, long, default_value_t = true, action = ArgAction::Set, default_missing_value = "true", num_args = 0..=1)]
        agent_control: bool,

        #[arg(env, long, default_value_t = 120, short = 't')]
        timeout_secs: u64,
        #[arg(env, long, default_value_t = false, action = ArgAction::Set, default_missing_value = "true", num_args = 0..=1)]
        overwrite: bool,
    },
}

#[cfg(test)]
mod tests {
    use super::Opt;
    use crate::shared::path::{default_enrollment_token_path, default_path_to_ossec_conf};
    use clap::Parser;

    #[test]
    fn oauth2_cli_uses_expected_defaults() {
        let parsed = Opt::parse_from(["client", "o-auth2"]);
        match parsed {
            Opt::OAuth2 {
                issuer,
                audience,
                client_id,
                endpoint,
                enrollment_token_path,
                ossec_conf_path,
                agent_groups,
                agent_control,
                overwrite,
                ..
            } => {
                assert_eq!(issuer, "https://login.wazuh.adorsys.team/realms/adorsys");
                assert_eq!(audience, "account");
                assert_eq!(client_id, "adorsys-machine-client");
                assert_eq!(
                    endpoint,
                    "https://cert.wazuh.adorsys.team/api/enrollment-token"
                );
                assert_eq!(enrollment_token_path, default_enrollment_token_path());
                assert_eq!(ossec_conf_path, default_path_to_ossec_conf());
                assert_eq!(agent_groups, "");
                assert!(agent_control);
                assert!(!overwrite);
            }
        }
    }

    #[test]
    fn oauth2_cli_allows_disabling_agent_control() {
        let parsed = Opt::parse_from(["client", "o-auth2", "--agent-control=false"]);
        match parsed {
            Opt::OAuth2 { agent_control, .. } => assert!(!agent_control),
        }
    }

    #[test]
    fn oauth2_cli_allows_overwrite_flag() {
        let parsed = Opt::parse_from(["client", "o-auth2", "--overwrite", "true"]);
        match parsed {
            Opt::OAuth2 { overwrite, .. } => assert!(overwrite),
        }
    }

    #[test]
    fn oauth2_cli_overwrite_explicit_false() {
        let parsed = Opt::parse_from(["client", "o-auth2", "--overwrite=false"]);
        match parsed {
            Opt::OAuth2 { overwrite, .. } => assert!(!overwrite),
        }
    }

    #[test]
    fn oauth2_cli_accepts_agent_groups_and_paths() {
        let parsed = Opt::parse_from([
            "client",
            "o-auth2",
            "--agent-groups",
            "default,web",
            "--enrollment-token-path",
            "/tmp/token",
            "--ossec-conf-path",
            "/tmp/ossec.conf",
        ]);
        match parsed {
            Opt::OAuth2 {
                agent_groups,
                enrollment_token_path,
                ossec_conf_path,
                ..
            } => {
                assert_eq!(agent_groups, "default,web");
                assert_eq!(enrollment_token_path, "/tmp/token");
                assert_eq!(ossec_conf_path, "/tmp/ossec.conf");
            }
        }
    }
}
