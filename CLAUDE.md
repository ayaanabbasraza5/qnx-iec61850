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
- Git is local only until the user connects GitHub. Do not push.

## Claims and evidence
- Every claim in the README must point to a file under `evidence/`.
- No QNX-vs-Linux performance comparisons or QNX benchmark numbers until the QNX licence terms have been checked.
- Long command output goes to files (`evidence/` or `logs/`); summarise in chat.

## Docs
- `docs/DECISIONS.md`: short dated decisions log.
- `docs/HANDOFF.md`: current status and next steps; update at the end of each session.
