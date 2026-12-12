# Physical Acer acceptance (Windows 11)
Run only a reviewed checkout in a standard account. Keep Defender/firewall/SmartScreen enabled. No malware, no personal files or accounts. Do not run installer or backup/restore alpha. Use an empty dedicated test folder with inert fixtures. Record commit SHA, Windows version, Python version, RAM, CPU, account type and Defender status (no usernames, private paths, credentials).
1. python -m unittest discover -s tests -v
2. python -m nitroguard lab ; python -m guard lab
3. python -m nitroguard health ; python -m nitroguard.adaptive audit
4. python -m nitroguard gui — verify rendering and start/stop on the dedicated test folder.
5. Check harmless .txt, harmless zip and .aria2 control fixture: no early analysis; no clean guarantee. Test queue separately using --queue-db outside downloads in a trusted directory. Restart and check queued work; compare against original.
6. Measure monitor RAM, CPU and game FPS with the same legal game, same settings and three runs each with/without watcher; native Windows protection always enabled. Report mean and peak. No invented threshold or performance claims.
7. Record failures, screenshots without personal data, and exact commit. EICAR only in separate disposable VM. Do not test real malware on the Acer.
Release acceptance requires independent reviewer and owner signoff, resolved security blockers and signed distribution. Physical test is NOT performed by this document.
