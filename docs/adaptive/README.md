# Nitro Adaptive Shield — alpha 01

## Scope
A first defensive implementation, not an OS security boundary. Ten named application profiles (Chrome, Edge, Firefox, Brave, VS Code, Steam, Epic, Discord, GitHub, GameGuard). Names only route telemetry, never establish cryptographic identity. No third-party credential access or alteration.

- `python -m nitroguard.adaptive audit` reads TPM readiness, configured LSASS ASR rule, Credential Guard, memory integrity, app control and recent Sysmon telemetry. Unavailable means unknown. Configured ASR does not prove effective enforcement; Credential Guard is not browser-cookie protection.
- `python -m nitroguard.adaptive profile vscode` displays a profile and its manual protection guidance.
- `python -m nitroguard.adaptive simulate chrome` demonstrates internal authorization before/after revocation, no real external incident.
- `LeaseGate` provides independent 256-bit ephemeral HMAC keys, short leases (1–60 seconds), generation rotation, suspension, expiration and explicit recovery review. The MAC authenticates a lease, not encryption. Keys are held in RAM; no persistent storage or TPM key creation. A confirmed incident immediately revokes leases within this one process; no new lease can be issued until operator review. These are prototype local authorizations with no production consumer yet. They are not Chrome/Steam/GitHub keys, and cannot resist arbitrary code execution inside the same process. Process restart loses state.
- `offline-lab.wsb` is a Windows Sandbox configuration for an empty, manually opened disposable environment. No network, clipboard, mapped directories or startup command. Requires supported Windows edition/virtualization. No automatic launch, no files transferred, no credentials, no malware. Confirm effective isolation in a harmless VM test before using it. Do not weaken host protections.

## Response workflow
A process access signal is a review event, not proof of attack. The operator confirms an incident → suspend local profile → contain affected device with supported OS/provider procedures → revoke provider sessions from a trusted device → review containment → allow new local leases. No automatic password reset, external revocation, policy change, process termination or network isolation is claimed.

## Known gaps
TPM-backed non-exportable keys, persistence/anti-rollback, an isolated privileged broker with access control and authenticated IPC, actual OS application isolation and enforcement, provider integrations, production consumers and tamper resistance remain future work. No guarantee of instant detection: existing Sysmon polling is nominally 15 s plus provider delay. Do not treat a profile as proof of protection. Recovery R1–R4 and branch consolidation remain blockers for release. UI untouched.

## Validation
`python -m unittest discover -s tests -p test_adaptive.py -v`
13 tests with synthetic data and mocks. Windows Sandbox and actual TPM/ASR diagnostics still need standard-user physical/VM validation. No tests claimed before CI results. Claude review; José authorizes merge.

Official references:
- https://learn.microsoft.com/en-us/windows/security/application-security/application-isolation/windows-sandbox/windows-sandbox-configure-using-wsb-file
- https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference
- https://learn.microsoft.com/en-us/powershell/module/trustedplatformmodule/get-tpm
