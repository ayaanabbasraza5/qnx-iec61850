# qnx-iec61850

A port of the open-source libiec61850 library (IEC 61850 GOOSE and MMS) to QNX 8.0, with a
protection relay and circuit breaker demo on two QNX guests in QEMU. One QNX resource manager
holds raw Ethernet access, a QNX security policy confines every program, and slm and
server-monitor keep the programs running.

- [Web demo](demo/): choose a scenario and follow, step by step, what happened in our test
  runs. Each step shows the evidence line behind it. The page does not run QNX.
- [Codelab](codelab/): guard raw Ethernet on QNX 8.0 with a resource manager and a security
  policy.
- [Threat model](THREAT_MODEL.md)
- [GOOSE message authentication](GOOSE_AUTH.md)
- [Decision log](DECISIONS.md)

Source code, evidence files and build instructions:
[github.com/ayaanabbasraza5/qnx-iec61850](https://github.com/ayaanabbasraza5/qnx-iec61850).
