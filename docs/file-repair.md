# Nitro FileRepair — alpha 01
Purpose: help recover games or files through trusted replacements instead of attempting arbitrary binary disinfection. The original download is never changed by this increment.

## Commands
From a reviewed repository checkout:
- `python -m nitroguard.repair inspect-zip sample.zip` — metadata-only archive triage, no extraction. Limits: 64 MiB compressed file, 2,048 listed entries, 512 MiB declared expansion, ratio 200. ZIP only. Limits are conservative, not malware signatures; ZIP central directory parsing still consumes memory.
- `python -m nitroguard.repair verify-original original.dll --sha256 PUBLISHER_HASH` — compare a local candidate (up to 512 MiB) with independently obtained official SHA-256. Does not establish publisher authenticity, scan the candidate, replace or execute it. Use trusted folders only; path substitution races remain.
- `python -m nitroguard.repair plan game.dll --verdict threat_detected --launcher steam` — conservative manual remediation plan; does not invoke a launcher. Epic supported too. Never execute a detected file. Defender remediation and authorized launcher repair are preferred.

## Design for the next stage
Download completed → Defender analysis → threat status → FileRepair plan → official launcher repair or documented Defender remediation → independent verification → rescan. Keep alert history; never silently rewrite downloads or clear quarantine. No replacement executable is generated from an infected executable. Do not remove security markers or change security settings. For document reconstruction use a separate format-specific reviewed sandbox pipeline with original preservation; it is not implemented here.

Game archives commonly exceed the inspection limit; report unsupported rather than claim coverage. Actual automatic repair, native launcher integration, GUI integration, RAR/7z, and format-specific reconstruction remain pending. Do not build atop insecure recovery operations until R1–R4 are reviewed. No malware tests except official EICAR in disposable VM; fixtures for this module contain inert text.

## Validation
`python -m unittest discover -s tests -p test_file_repair.py -v`
`python -m unittest discover -s tests -v`
No test execution claimed until CI logs are observed. Claude reviews the bounds, error handling, Windows behavior and contract; José approves any merge.
