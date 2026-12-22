use wazuh_cert_oauth2_model::models::enrollment_token::{
    EnrollmentTokenRequest, EnrollmentTokenResponse,
};
use wazuh_cert_oauth2_model::models::errors::AppResult;
use wazuh_cert_oauth2_model::services::http_client::HttpClient;

/// Request a Wazuh 5 enrollment token from the cert server for the current subject.
pub async fn submit_enrollment_token(
    http: &HttpClient,
    endpoint: &str,
    token: &str,
    request: &EnrollmentTokenRequest,
) -> AppResult<EnrollmentTokenResponse> {
    http.post_json_auth(endpoint, token, request).await
}

#[cfg(test)]
mod tests {
    use super::submit_enrollment_token;
    use wazuh_cert_oauth2_model::models::enrollment_token::EnrollmentTokenRequest;
    use wazuh_cert_oauth2_model::services::http_client::HttpClient;
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[tokio::test]
    async fn submit_enrollment_token_posts_request_with_bearer_auth() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/enrollment-token"))
            .and(header("authorization", "Bearer tok-123"))
            .respond_with(ResponseTemplate::new(200).set_body_raw(
                r#"{
                    "token":"ENROLL-TOKEN",
                    "id":"AAECAwQFBgcICQoLDA0ODw",
                    "address":"manager.example.com",
                    "port":1517,
                    "prefix":null,
                    "expires":"2026-09-09T05:12:40+00:00",
                    "expires_unix":1788000000,
                    "pin_hex":"abcd",
                    "wazuh_agent_name":"agent-1",
                    "groups":["default"]
                }"#,
                "application/json",
            ))
            .mount(&server)
            .await;

        let http = HttpClient::new_with_defaults().expect("http client");
        let resp = submit_enrollment_token(
            &http,
            &format!("{}/enrollment-token", server.uri()),
            "tok-123",
            &EnrollmentTokenRequest {
                overwrite: Some(true),
                wazuh_agent_name: Some("agent-1".to_string()),
                groups: Some(vec!["default".to_string()]),
            },
        )
        .await
        .expect("submit should succeed");

        assert_eq!(resp.token, "ENROLL-TOKEN");
        assert_eq!(resp.id, "AAECAwQFBgcICQoLDA0ODw");
        assert_eq!(resp.port, Some(1517));
        assert_eq!(resp.groups, vec!["default".to_string()]);
    }
}
