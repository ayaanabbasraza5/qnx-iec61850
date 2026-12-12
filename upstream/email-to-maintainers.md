# Draft email to the libiec61850 maintainers (private)

To: info@libiec61850.com
Subject: libiec61850 v1.6.2.1: two GOOSE receiver fixes and a few findings from a QNX port

Hello,

I ported libiec61850 v1.6.2.1 to QNX 8.0 for a hackathon project
(https://github.com/ayaanabbasraza5/qnx-iec61850, GPL-3.0). While doing it I found two bugs in
the GOOSE receiver and a few smaller issues. I would like to offer the fixes to you. I have not
signed any contributor agreement; if you need one before you can take a patch, please tell me
what it involves and I will read it first.

1. VLAN priority and VLAN ID in parseGooseMessage() (src/goose/goose_receiver.c)

   priority = buffer[bufPos + 2] & 0xF8 >> 5;
   vlanId = ((buffer[bufPos + 2] & 0x07) << 8) + buffer[bufPos + 3];

   By C precedence the first line is "& (0xF8 >> 5)", that is "& 7", so it returns the low three
   bits of the VLAN ID's top nibble instead of the priority. Frames sent with priority 4 are
   reported as 0. The second line masks with 0x07 and drops bit 11 of the VLAN ID. Fix: masks
   0xE0 (then >> 5) and 0x0F. Patch:
   https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/patches/0007-goose-receiver-vlan-priority-and-id.patch

2. One-byte over-read on an empty GOOSE APDU (same file)

   A frame whose GOOSE Length field is 8 (no APDU) passes the "apduLength < 0" check and the
   "numbytes < length + headerLength" size check, and parseGoosePayload() then reads the APDU
   tag one byte past the end of the frame. Found with your fuzz target fuzz_goose_subscriber
   under AddressSanitizer. Fix: refuse apduLength < 1, which keeps frames of exactly their
   declared size (the problem behind issue #603). Patch and the input that reproduces it:
   https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/patches/0008-goose-receiver-reject-empty-apdu.patch
   https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/tests/fuzz-regress/goose-empty-apdu.bin

   I have kept this one out of public issues, since it is a memory-safety bug in code that
   reads network input.

Other findings, without patches:

- Destructors are called through a cast to void (*)(void*), for example
  LinkedList_destroyDeep() with GooseSubscriber_destroy. UBSan's "function" check reports this
  as undefined behaviour and stops every fuzz target at the first such call.
- fuzz/fuzz_goose_subscriber.c has no return statement at the end of LLVMFuzzerTestOneInput().
- With one GooseReceiver kept across many inputs, LeakSanitizer once reported a one-byte leak
  (the components block of an empty array from parseAllDataUnknownValue). It did not
  reproduce from a single input and I did not find the cause.
- A replayed frame with a lower stNum is accepted (as in issue #606); I confirmed it on
  v1.6.2.1 with a captured trip frame.

The port also needed changes that may be useful upstream: a QNX branch in the CMake files,
POLL_IN where POLLIN is meant in the BSD socket HAL, the cloning /dev/bpf and the O_NONBLOCK
setting in the BSD Ethernet HAL, a BPF filter that accepts 802.1Q-tagged GOOSE, and two
examples that pass NULL to printf("%s"). They are in the same patches folder; I can send any
of them separately if you want them.

Thank you for the library.

Syed Ayaan Abbas
