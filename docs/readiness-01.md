# GUARD-READINESS-01 — alpha incremental

Ported from PR #13 onto Claude structure-01 @ 61d86f38eb29fe9e6ab253f68c9d39703c4d71b1. No merge into main. Run from repository root with Python 3.11+; use trusted folders and standard user. Never install unknown software for testing.

## Accounts
`py -3 -m nitroguard.readiness account steam --mfa-or-passkey yes --unique-password yes`
Steam, Epic, Google, Microsoft supported. Answers are self-reported; no credential storage, provider login, phishing blocking or verification of MFA. Use a standard separate Windows account and trusted device for account changes.

## Incident recovery
`py -3 -m nitroguard.readiness incident account` (also ransomware, unknown).
Read-only checklist; no automatic isolation or remediation.
Backup and restore reuse GUARD-RECOVERY-01: one selected ordinary document, up to 64 MiB, matching supported extensions, no overwrite; confirmation required. Use trusted directories, not an infected system. Example with synthetic note.txt and existing directories:
`py -3 -m nitroguard.readiness backup C:\Test\note.txt E:\Backup\note.txt --confirm`
`py -3 -m nitroguard.readiness restore E:\Backup\note.txt C:\Test\restored.txt --sha256 HASH --confirm`
Keep trusted hash separately. No automated backup, encryption or malware clearance; directory races remain; partial output possible on failure. Inspect manually; do not use incomplete copies.

## Gaming
`py -3 -m nitroguard.readiness gaming-policy --active` gives proposed scheduling policy only. Service prototype preserves monitoring cadence and supports notification-only gaming mode; policy does not defer actual backup/scan jobs.
`py -3 -m nitroguard.readiness gaming-probe --cycles 3` measures Python CPU/wall time while reading Sysmon events at 15s cadence. No native policy changes. PowerShell/Defender overhead, FPS, RAM and GPU are not measured. Truncated/unavailable logs are not safe verdicts.

## Distribution
`py -3 installer/build_alpha.py NitroGameGuard-alpha.zip` from a reviewed commit with Git installed. Builds committed source allowlist and SHA-256 sidecar. Hash is integrity only, not authenticity; unsigned, not an installer, no auto-update. Do not distribute as antivirus. Code signing and trusted publisher verification remain blocked on certificate/procedure. Source package script itself is not included.

## Acer validation
1. Download reviewed branch from GitHub. Use disposable Windows VM first; do not disable Defender or other protections. Run as standard user.
2. Run VALIDAR.cmd (unit suite, read-only health/identity diagnostic, Sysmon probe); absent Sysmon/Defender must be reported as unavailable, not success.
3. Open INICIAR.cmd; confirm no errors, health state consistent with Windows Security.
4. Test backup/restore with a harmless text file, wrong hash, existing destination. Verify original remains unchanged.
5. Check standard account vs filtered admin UAC in a test VM. Verify archive detections with official EICAR test procedure in disposable VM only; do not add exclusions or run real malware.
6. On Acer, record Task Manager process-tree CPU/RAM, disk, and comparable FPS/1% low from same game/settings, three runs with/without Guard. Report OS build, commit, durations and pass/fail; omit account names and paths. No measurements currently available.
7. Do not claim validation until reviewed evidence exists. Claude reviews implementation; José approves any merge.
