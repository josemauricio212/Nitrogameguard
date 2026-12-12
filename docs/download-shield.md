# GUARD-004 experimental download monitor
This iteration extends PR #2; no merge or policy changes. Commands:
- python -m guard.protect --help
- python -m guard.protect downloads "D:\Games\Downloads" --interval 15
- Add --auto-scan only with consent; Defender may remediate. Ctrl+C stops.
- python -m guard.protect health
- python -m guard.protect execution
- python -m guard.protect personal
- python -m guard.protect emergency

Polling of a dedicated selected folder, not Hydra-specific integration. First snapshot includes existing candidate files. One inspection per cycle, 2 GiB automatic size limit, 10,000 entries per snapshot, no recursive archive extraction. Metadata stability is not completion, missed transient files possible. No filesystem security boundary; races remain. Never launches files. Defender request is inconclusive, not approval. Security posture checks read only; execution policy enforcement, true isolation, event-driven watcher, persistence monitoring and actual incident automation remain future tasks. Windows provider permissions and performance unvalidated. Use only disposable harmless files for testing; never run unknown installers.
