# Security

Demonstration project, not certified for use in a real substation or any safety-related system.

This repository is a port and a demo. It has no security support process: no supported
versions and no response times. The threat model in `docs/THREAT_MODEL.md` lists what the
design stops and what is still open.

Known gaps:
- GOOSE authentication is optional. It is on by default in the production images and off by
  default on the development image. With it off, a forged frame with higher counters is
  accepted (`evidence/auth-test.txt`). With it on, both guards share one pre-shared key and
  there is no key rotation.
- MMS runs without TLS (no IEC 62351-4): the ACSE password crosses the network in clear text.
- The development image allows root login over ssh with a key. The production images have no
  login.

## Reporting a problem

- In this project's code (`apps/`, `scripts/`, `patches/`): open an issue on this repository.
- In libiec61850 itself: report it to the upstream project as its SECURITY.md asks
  (info@libiec61850.com), not in a public issue here.
- In QNX: report it to BlackBerry QNX.
