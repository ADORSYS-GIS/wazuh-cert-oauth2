# ADR-0011: The cert-oauth2 installer owns the `<agent_name>` anchor in the enrollment block

> The cert-oauth2 installer guarantees an empty `<agent_name>` element exists in the agent's `<enrollment>` block, so the client can write the OAuth2-derived name before the agent enrols.

## Metadata

| Field | Value |
| :--- | :--- |
| **Document ID** | ADR-0011 |
| **Status** | `Accepted` |
| **Date** | 2026-12-03 |
| **Deciders** | Wazuh maintainers |
| **Governs** | `scripts/windows/install.ps1`, `scripts/linux/install.sh`, `scripts/macos/install.sh` |
| **Amends** | N/A |
| **Amended by** | N/A |
| **Supersedes** | N/A |
| **Superseded by** | N/A |

## Context

The client's `set_name` replaces the body of an **existing** `<agent_name>` element in `ossec.conf`. If the element is absent, the name is never written and the agent enrols with its hostname. The element is not guaranteed to exist:

- The Wazuh Windows MSI (`src/win32/InstallerScripts.vbs`) creates the `<enrollment>` block when any registration property is set, but emits `<agent_name>` **only when `WAZUH_AGENT_NAME` is passed**. `wazuh-agent` passes `WAZUH_AGENT_GROUP` (for the OS group / SCA policies) but not `WAZUH_AGENT_NAME`, because the real name is derived from the OAuth2 `name` claim at enrolment time and is unknown at install time.
- Upstream's Linux/macOS `register_configure_agent.sh` writes a template block containing `<agent_name>agent</agent_name>` and then **deletes** it when `WAZUH_AGENT_NAME` is empty.

The deciding forces are:

- The client must never silently enrol with the hostname.
- The agent name is OAuth2-derived and cannot be supplied to the OS installer.
- The fix must cover both freshly created and pre-existing enrollment blocks (re-installs, upgrades, images).
- The cert-oauth2 installer already owns the enrollment block's certificate configuration, so it is the natural owner of the anchor.

## Decision

We will make the cert-oauth2 installer ensure an empty `<agent_name>` element exists in the enrollment block before it writes the certificate and key paths. On Windows, `ConfigureEnrollment` in `scripts/windows/install.ps1` adds `<agent_name></agent_name>` in the existing-enrollment branch when the element is missing; the Linux and macOS installers do the same in `check_enrollment`. The client fills the element with the OAuth2-derived name during enrolment.

A companion change in `wazuh-agent/scripts/windows/install.ps1` adds the same anchor immediately after the MSI creates the block, mirroring `configure_enrollment_group` on Linux/macOS. The cert-oauth2 change is the platform-agnostic guarantee; the `wazuh-agent` change keeps the anchor present for the pinned installer version.

## Options considered

| Option | Verdict | Why (one line) |
| :--- | :--- | :--- |
| Cert-oauth2 installer ensures the anchor | Adopted | Platform-agnostic, covers pre-existing blocks, owned by the component that needs it. |
| Rely on the OS installer to create the anchor | Rejected | The Windows MSI omits it; upstream Linux/macOS deletes it when `WAZUH_AGENT_NAME` is empty. |
| Pass `WAZUH_AGENT_NAME` to the MSI | Rejected | The name is OAuth2-derived and unknown at install time; the GUI's static `wazuh-agent` would be wrong. |
| Client creates the element when missing | Rejected | The client should not restructure the config; v0.4.3 silently no-ops and v0.5.0 errors out. |

## Consequences

**Not part of this decision:** the value written into `<agent_name>` (owned by the client's `generate_agent_name`), and the agent group value (owned by `wazuh-agent`).

### Impact

**Benefits**

- Windows agents enrol under the OAuth2-derived name instead of the hostname.
- The anchor is present regardless of which installer created the enrollment block.
- The failure is no longer silent: with the anchor present, `set_name` succeeds; with v0.5.0 it errors if the anchor is ever missing again.

**Costs**

- The installer writes an empty element that the client must fill; an agent that never runs the client keeps an empty name and falls back to the hostname.

**Risks**

- None beyond the intended behaviour change.

### Accepted limits

- The fix does not retroactively rename agents that already enrolled with their hostname; those must re-enrol.

### Done when

- [x] The Windows installer adds `<agent_name>` to an existing enrollment block when missing.
- [x] The Linux installer adds `<agent_name>` to an existing enrollment block when missing.
- [x] The macOS installer adds `<agent_name>` to an existing enrollment block when missing.
- [x] `checksums.sha256` is regenerated for the changed scripts.
- [ ] A new cert-oauth2 release is cut and `WOPS_VERSION` is bumped in `wazuh-agent` so the pinned installer picks up the fix.

### Revisit when

- The client stops requiring a pre-existing `<agent_name>` element, or the OS installers start emitting the anchor themselves.

## Rollback

Revert the installer change; agents then fall back to the previous behaviour (hostname when the anchor is absent).

## Solution implementation

| Kind | Tracking | Status | What it covers |
| :--- | :--- | :--- | :--- |
| Issue | [ADORSYS-GIS/wazuh-cert-oauth2#437](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/issues/437) | Open | Reports the Windows hostname-enrolment regression |
| PR | [ADORSYS-GIS/wazuh-cert-oauth2#438](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/pull/438) | Open | Adds the anchor and this ADR |
| Commit | TBD | TBD | Merge commit for the PR |
