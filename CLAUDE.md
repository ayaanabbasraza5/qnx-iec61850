# Project rules: libiec61850 on QNX 8.0

QNX Global Hackathon (Devpost), category "Open-Source Contribution & Ports".
Goal: port libiec61850 (IEC 61850 MMS + GOOSE, GPLv3) to QNX 8.0 x86_64, run under QEMU.

## Deadlines
- Hard: Tue 15 Dec 2026 14:00 US Eastern (Wed 16 Dec 00:00 PKT).
- Our target: Tue 15 Dec 2026 00:00 PKT.

## Folder limits
- Work only in `/home/syedayaan/qnx-iec61850`; scratch in `/home/syedayaan/qnx-work`.
- Read-only use of the SDP at `/home/syedayaan/qnx800` (source `qnxsdp-env.sh`).
- Never touch `/mnt/c`, `/mnt/d`, `/mnt/e` or any other project.
- No sudo: if needed, stop and give the user the exact command.

## Repo rules
- Not a fork: fetch upstream by pinned URL + SHA-256 checksum; commit only our patches, build files and code.
- No secrets: no myQNX credentials, licence keys, SSH private keys or `.qnx` licence files in git.
- Built images and binaries stay out of git (see `.gitignore`).
- Remote: github.com/ayaanabbasraza5/qnx-iec61850 (connected 2026-12-11). Commit and push to main at each working milestone.
- No AI attribution in commits or pull requests: no "Co-Authored-By" line and no "Generated with Claude Code" or similar line (rule from 2026-12-12; also off in `.claude/settings.json`). Do not rewrite or force-push existing history for this; that is done separately.

## Claims and evidence
- Every claim in the README must point to a file under `evidence/`.
- Licence checked 2026-12-11 (QNX non-commercial licence v7, clause 4.6(i), `evidence/qnx-licence-check.txt`): publish no measured times, benchmark numbers or QNX-vs-Linux comparisons. Tests report pass/fail against configured thresholds; run `scripts/notime.py fix` on new evidence and `scripts/notime.py check` before committing.
- Every program logs "Demonstration only. Not for use in a real substation or any safety-related system." at start-up, and the README starts with that line.
- Long command output goes to files (`evidence/` or `logs/`); summarise in chat.

## Docs
- `docs/DECISIONS.md`: short dated decisions log.
- `docs/HANDOFF.md`: current status and next steps; update at the end of each session.

## Writing style
Applies to everything a person reads: README, docs, patch notes, commit messages, the Devpost write-up, code comments, the video script.
- Write like a competent engineer writing by hand: professional, clear, plain.
- Short sentences, active voice, simple words. Concrete facts and numbers, backed by files in `evidence/`.
- No hype or marketing words (e.g. "revolutionary", "seamless", "cutting-edge", "robust", "leverage", "unlock", "game-changing", "delve").
- No emojis, no exclamation marks, no filler openings, no closing summaries.
- Say plainly what does not work yet and what was not tested.
