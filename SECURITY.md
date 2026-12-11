# Security

Demonstration only. Not for use in a real substation or any safety-related system.

This is a hackathon port and demo. It is not a product and receives no
security support. The threat model, what the design stops and what is still
open, is in `docs/THREAT_MODEL.md`.

Known gaps, by design of this demo:
- GOOSE messages are not authenticated (no IEC 62351-6): a forged frame with
  higher counters is accepted.
- MMS runs without TLS (no IEC 62351-4): the ACSE password crosses the
  network in clear text.
- The development image allows root login over ssh with a key.

## Reporting a problem

- In our code (`apps/`, `scripts/`, `patches/`): open an issue on this
  repository.
- In libiec61850 itself: report it to the upstream project as its
  SECURITY.md asks (info@libiec61850.com), not in a public issue here.
- In QNX: report it to BlackBerry QNX.
