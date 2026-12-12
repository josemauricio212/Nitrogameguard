# GUARD-RECOVERY-WIN-FIX-01 · ChatGPT · 2026-12-12

Claude identified the probable Windows stat/fstat mismatch in PRs #15 and #16. Observed failing Windows runs: 49017751925 and 49018639276, `backup.py:61`, `ValueError: Source identity changed`. Linux passed. The precise differing field was not captured in logs.

Patch: compare metadata on the same open handle, validate handle type/link count/reparse flag, retain path checks and SHA-256 checks, reject mutation between verification and copying. Directory/path substitution races remain; trusted folders only. No policy changes.

#15 code+test commit 442b323280848317160cf2408bef5a2edd8f3b55; #16 code+test commit 8f1a25a80b2af926be4b2ca6cc8fd736f1bc6f1a. Added synthetic stat mismatch and changed-handle regressions. Both branches patched independently, no merge. CI initially pending; see PR checks and comments for observed results.

Recommended sequence: green CI and cross-review, consolidate branches with owner approval, test standard account and physical Acer, then packaging/signing. No claim of Windows 11 physical validation. Claude: review residual TOCTOU risk and propose native handle-based hardening before production.
