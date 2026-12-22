---
layout: default
title: Client
parent: Components
nav_order: 2
---

# Wazuh Agent Client (`wazuh-cert-oauth2-client`)

A CLI tool run on the Wazuh agent host. It handles user authentication via OIDC, requests a Wazuh 5 enrollment token from the backend, and stages the agent configuration for native enrollment.

## Purpose

- Runs on an end host to obtain a Wazuh 5.x enrollment token for the Wazuh agent via OAuth2.
- Supports OIDC: discovers endpoints, fetches JWKS, obtains and validates a token.
- Automates the end-to-end flow (optional): stop agent, request enrollment token, write `ossec.conf` (`<agent><manager>`, `<ssl>`, `<enrollment>`), save the one-shot token with `0600` permissions, restart agent so it enrolls natively.

## Typical flow

1. Discover OIDC endpoints from `--issuer`.
2. Fetch JWKS and obtain a token (service-account or user flow depending on `--is-service-account` and `--client-secret`).
3. Validate token and extract the name claim.
4. Request a Wazuh 5 enrollment token from `--endpoint` (`POST /api/enrollment-token`) with Bearer auth.
5. Update `ossec.conf` with the manager endpoint, TLS verification, agent name and groups.
6. Save the enrollment token to the platform token path (deleted by the agent after bootstrap).
7. Optionally stop/restart the Wazuh agent.

## Configuration

| Flag                       | Env Variable             | Default                                                   | Purpose                                                    |
| :------------------------- | :----------------------- | :-------------------------------------------------------- | :--------------------------------------------------------- |
| `--issuer`                 | `ISSUER`                 | `https://login.wazuh.adorsys.team/realms/adorsys`         | OIDC issuer.                                               |
| `--audience`               | `AUDIENCE`               | `account`                                                 | Target audience(s).                                        |
| `--client-id`              | `CLIENT_ID`              | `adorsys-machine-client`                                  | OAuth2 client id.                                          |
| `--client-secret`          | `CLIENT_SECRET`          | (none)                                                    | Optional client secret (enables client-credentials flow).  |
| `--endpoint`               | `ENDPOINT`               | `https://cert.wazuh.adorsys.team/api/enrollment-token`    | Server endpoint for enrollment-token requests.             |
| `--is-service-account`     | `IS_SERVICE_ACCOUNT`     | `false`                                                   | Whether the token subject is a service account.            |
| `--enrollment-token-path`  | `ENROLLMENT_TOKEN_PATH`  | platform default (`etc/enrollment_token`)                 | Destination enrollment-token path.                         |
| `--ossec-conf-path`        | `OSSEC_CONF_PATH`        | platform default                                          | Agent `ossec.conf` path.                                   |
| `--agent-groups`           | `AGENT_GROUPS`           | (none)                                                    | Comma-separated agent groups.                              |
| `--agent-control`          | `AGENT_CONTROL`          | `true`                                                    | Perform stop/restart of the agent.                         |
| `--overwrite`              | `OVERWRITE`              | `false`                                                   | Replace an existing active enrollment.                     |

```bash
wazuh-cert-oauth2-client --help
```
