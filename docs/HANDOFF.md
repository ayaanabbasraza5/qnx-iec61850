# Handoff

## Status (2026-12-11)
- Repo created with project rules. Gate test (QNX 8.0 boots in QEMU and runs a qcc-built program) in progress.

## Next steps
1. Finish gate test and save proof under `evidence/`.
2. Fetch libiec61850 at a pinned release + checksum; cross-compile with qcc.
3. Run MMS server/client and GOOSE examples in the QNX guest; capture with tshark.
4. README with build/run instructions (QNX version, QEMU target, toolchain).
