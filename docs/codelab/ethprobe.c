/*
 * ethprobe.c - test client for the codelab (QNX 8.0).
 *
 * Tries three things and prints one line for each:
 *   1. open /dev/bpf for read/write (raw Ethernet: should be refused);
 *   2. write a minimal GOOSE frame to /dev/ethguard (allowed for the sender);
 *   3. write a frame with another EtherType (IPv4) to /dev/ethguard (refused).
 *
 * Build: qcc -Vgcc_ntox86_64 -Wall -Wextra -o ethprobe ethprobe.c
 * Run:   on -T sender_t -u 1202:1200 /data/codelab/ethprobe
 *        on -T intruder_t /data/codelab/ethprobe        (root, confined type)
 *
 * Demonstration only. Not for use in a real substation or any safety-related system.
 */
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

/* A short GOOSE frame: destination 01:0c:cd:01:00:30, source (the guard
 * replaces it), EtherType 0x88B8, APPID 0x3fff, Length, two reserved
 * fields, then a tiny APDU. Enough for the guard's checks; not a full
 * GOOSE PDU, so a receiver would not accept it as a message. */
static const uint8_t goose[60] = {   /* padded with zeros to the Ethernet minimum */
    0x01, 0x0c, 0xcd, 0x01, 0x00, 0x30, 0, 0, 0, 0, 0, 0, 0x88, 0xb8,
    0x3f, 0xff, 0x00, 0x0c, 0x00, 0x00, 0x00, 0x00,
    0x61, 0x02, 0x80, 0x00,
};

static void
tryWrite(const char* what, const uint8_t* frame, size_t n)
{
    int fd = open("/dev/ethguard", O_WRONLY);
    if (fd == -1) {
        printf("open /dev/ethguard O_WRONLY: refused (%s)\n", strerror(errno));
        return;
    }
    if (write(fd, frame, n) == (ssize_t) n)
        printf("%s to /dev/ethguard: sent\n", what);
    else
        printf("%s to /dev/ethguard: refused (%s)\n", what, strerror(errno));
    close(fd);
}

int
main(void)
{
    printf("ethprobe: uid %d\n", (int) getuid());

    int fd = open("/dev/bpf", O_RDWR);
    if (fd == -1) {
        printf("open /dev/bpf O_RDWR: refused (%s)\n", strerror(errno));
    } else {
        printf("open /dev/bpf O_RDWR: ALLOWED\n");
        close(fd);
    }

    tryWrite("GOOSE frame", goose, sizeof(goose));

    uint8_t other[sizeof(goose)];
    memcpy(other, goose, sizeof(goose));
    other[12] = 0x08;   /* EtherType 0x0800 (IPv4) */
    other[13] = 0x00;
    tryWrite("non-GOOSE frame", other, sizeof(other));
    return 0;
}
