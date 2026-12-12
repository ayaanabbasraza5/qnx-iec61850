# qnx-iec61850

A port of the libiec61850 library (IEC 61850 GOOSE and MMS) to QNX 8.0, with a small protection
relay and breaker demo on two QNX guests in QEMU.

**Demonstration only. Not for use in a real substation or any safety-related system.**

- [Recorded demo](demo/): press a button and follow, step by step, what happened in our test runs.
  The page does not run QNX.
- [Codelab](codelab/): guard raw Ethernet on QNX 8.0 with a resource manager and a security policy.
- [Threat model](THREAT_MODEL.md)
- [GOOSE message authentication: design and as built](GOOSE_AUTH.md)
- [Decision log](DECISIONS.md)

Source code, evidence files and build instructions:
[github.com/ayaanabbasraza5/qnx-iec61850](https://github.com/ayaanabbasraza5/qnx-iec61850).
