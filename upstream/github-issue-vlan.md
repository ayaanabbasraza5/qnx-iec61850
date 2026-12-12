# Draft public GitHub issue (VLAN bug only)

Repository: https://github.com/mz-automation/libiec61850/issues

Title: GOOSE receiver decodes the VLAN priority and VLAN ID with the wrong masks

Body:

In `parseGooseMessage()` (`src/goose/goose_receiver.c`, v1.6.2.1) the 802.1Q tag is decoded
like this:

```c
priority = buffer[bufPos + 2] & 0xF8 >> 5;
vlanId = ((buffer[bufPos + 2] & 0x07) << 8) + buffer[bufPos + 3];
```

The TCI is priority (3 bits), DEI (1 bit), VLAN ID (12 bits).

- In the first line `>>` binds tighter than `&`, so it is `buffer[bufPos + 2] & (0xF8 >> 5)`,
  that is `& 7`. The result is the low three bits of the VLAN ID's top nibble, not the
  priority.
- In the second line the mask `0x07` drops bit 11 of the VLAN ID.

How it shows: frames sent with VLAN priority 4 and VLAN ID 0 (tshark shows priority 4) are
reported with priority 0 by the subscriber, for example in `goose_observer`.

Suggested fix:

```c
/* TCI: priority (3 bits), DEI (1 bit), VLAN ID (12 bits) */
priority = (buffer[bufPos + 2] & 0xE0) >> 5;
vlanId = ((buffer[bufPos + 2] & 0x0F) << 8) + buffer[bufPos + 3];
```

Patch: https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/patches/0007-goose-receiver-vlan-priority-and-id.patch

Found while porting the library to QNX 8.0; the same code runs on every platform.
