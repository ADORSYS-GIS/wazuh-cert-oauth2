use wazuh_cert_oauth2_model::models::document::DiscoveryDocument;
use wazuh_cert_oauth2_model::models::enrollment_token::EnrollmentTokenRequest;
use wazuh_cert_oauth2_model::models::errors::{AppError, AppResult};
use wazuh_cert_oauth2_model::services::http_client::HttpClient;
use wazuh_cert_oauth2_model::services::jwks::validate_token;

use crate::services::agent_name::generate_agent_name;
use crate::services::get_token::{GetTokenParams, get_token};
use crate::services::restart_agent::restart_agent;
use crate::services::save_to_file::save_enrollment_token;
use crate::services::stop_agent::stop_agent;
use crate::services::submit_enrollment::submit_enrollment_token;
use crate::shared::cli::Opt;
use crate::shared::ossec_conf::{build_endpoint, configure_agent};

#[derive(Debug, Clone)]
pub struct FlowParams {
    issuer: String,
    audience_csv: String,
    client_id: String,
    client_secret: Option<String>,
    endpoint: String,
    is_service_account: bool,
    enrollment_token_path: String,
    ossec_conf_path: String,
    agent_groups_csv: String,
    agent_control: bool,
    timeout_secs: u64,
    overwrite: bool,
}

impl From<Opt> for FlowParams {
    fn from(value: Opt) -> Self {
        match value {
            Opt::OAuth2 {
                issuer,
                audience,
                client_id,
                client_secret,
                endpoint,
                is_service_account,
                enrollment_token_path,
                ossec_conf_path,
                agent_groups,
                agent_control,
                timeout_secs,
                overwrite,
            } => Self {
                issuer,
                audience_csv: audience,
                client_id,
                client_secret,
                endpoint,
                is_service_account,
                enrollment_token_path,
                ossec_conf_path,
                agent_groups_csv: agent_groups,
                agent_control,
                timeout_secs,
                overwrite,
            },
        }
    }
}

pub async fn run_oauth2_flow(params: &FlowParams) -> AppResult<()> {
    let kc_audiences = params
        .audience_csv
        .split(',')
        .map(str::to_string)
        .collect::<Vec<String>>();
    let groups: Vec<String> = params
        .agent_groups_csv
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();
    let http = HttpClient::new_with_defaults()?;
    let document: DiscoveryDocument = http
        .fetch_json(&format!(
            "{}/.well-known/openid-configuration",
            params.issuer
        ))
        .await?;
    if params.agent_control {
        info!("Stopping agent");
        stop_agent().await?;
    }
    info!("Getting JWKS");
    let jwks = http.fetch_json(&document.jwks_uri).await?;

    debug!("Getting token");
    let token = get_token(
        &http,
        GetTokenParams {
            document,
            client_id: params.client_id.clone(),
            client_secret: params.client_secret.clone(),
            is_service_account: params.is_service_account,
            timeout_secs: params.timeout_secs,
        },
    )
    .await?;

    debug!("Validating token & getting the name claim");
    let claims = validate_token(&token, &jwks, &Some(kc_audiences)).await?;

    let agent_name = if params.agent_control {
        let name = claims.get_name().ok_or(AppError::JwtMissingName)?;
        Some(generate_agent_name(&name))
    } else {
        None
    };

    debug!(
        "Requesting Wazuh 5 enrollment token, overwrite={}",
        params.overwrite
    );
    let enrollment = submit_enrollment_token(
        &http,
        &params.endpoint,
        &token,
        &EnrollmentTokenRequest {
            overwrite: Some(params.overwrite),
            wazuh_agent_name: agent_name.clone(),
            groups: if groups.is_empty() {
                None
            } else {
                Some(groups)
            },
        },
    )
    .await?;

    let manager_endpoint = build_endpoint(
        &enrollment.address,
        enrollment.port,
        enrollment.prefix.as_deref(),
    );
    let resolved_agent_name = enrollment
        .wazuh_agent_name
        .as_deref()
        .or(agent_name.as_deref());

    debug!("Configuring Wazuh agent for token enrollment");
    configure_agent(
        &params.ossec_conf_path,
        &manager_endpoint,
        resolved_agent_name,
        &enrollment.groups,
    )
    .await?;

    debug!("Saving enrollment token");
    save_enrollment_token(&params.enrollment_token_path, &enrollment.token).await?;

    if params.agent_control {
        info!("Enrollment token staged; restarting agent to enroll");
        restart_agent().await?;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::FlowParams;
    use crate::shared::cli::Opt;

    #[test]
    fn flow_params_are_mapped_from_oauth2_opt() {
        let opt = Opt::OAuth2 {
            issuer: "https://issuer.example/realms/demo".to_string(),
            audience: "account,api".to_string(),
            client_id: "client-id".to_string(),
            client_secret: Some("client-secret".to_string()),
            endpoint: "https://cert.example/api/enrollment-token".to_string(),
            is_service_account: true,
            enrollment_token_path: "/tmp/enrollment_token".to_string(),
            ossec_conf_path: "/tmp/ossec.conf".to_string(),
            agent_groups: "default,web".to_string(),
            agent_control: false,
            timeout_secs: 120,
            overwrite: true,
        };

        let params = FlowParams::from(opt);

        assert_eq!(params.issuer, "https://issuer.example/realms/demo");
        assert_eq!(params.audience_csv, "account,api");
        assert_eq!(params.client_id, "client-id");
        assert_eq!(params.client_secret.as_deref(), Some("client-secret"));
        assert_eq!(params.endpoint, "https://cert.example/api/enrollment-token");
        assert!(params.is_service_account);
        assert_eq!(params.enrollment_token_path, "/tmp/enrollment_token");
        assert_eq!(params.ossec_conf_path, "/tmp/ossec.conf");
        assert_eq!(params.agent_groups_csv, "default,web");
        assert!(!params.agent_control);
        assert!(params.overwrite);
    }
}
