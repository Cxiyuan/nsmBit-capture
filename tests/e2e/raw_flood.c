/* Test-only sustained frame flooder for the stage-2 overload scenario.
 *
 * The Python `send-raw` helper tops out at tens of thousands of small frames
 * per second, which is not always enough to keep the 64/128 MiB ring buffer
 * continuously non-empty. This tiny C program sends prebuilt Ethernet frames
 * from the test netns in a tight loop so the capture loop really is under
 * sustained load while SIGINT/SIGTERM, `--duration` and the stats interval are
 * exercised. It is never shipped and never part of the probe.
 *
 * Usage: raw_flood IFACE SRC_MAC DST_MAC FRAME_LEN SECONDS [RATE_PPS]
 *
 * RATE_PPS is optional. When it is positive the sender paces frames with an
 * absolute CLOCK_MONOTONIC schedule (for example 81000 pps ≈ 1 Gbit/s with
 * 1500-byte frames). When omitted or zero the loop sends as fast as the
 * socket accepts.
 *
 * Frames use ethertype 0x88B5 (non-IP) with a fixed marker, so a configured
 * userspace filter rejects them and the test does not fill the output file.
 * SIGTERM/SIGINT stop the sender cleanly; the test kills it after the capture
 * under test has exited.
 */

#define _GNU_SOURCE

#include <arpa/inet.h>
#include <errno.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <net/if.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define MAX_FRAME 2048
#define MARKER "NSMBFLOOD"

static volatile sig_atomic_t stop_requested = 0;

static void handle_signal(int signum)
{
    (void)signum;
    stop_requested = 1;
}

static int parse_mac(const char *text, unsigned char out[6])
{
    unsigned int bytes[6];
    if (sscanf(text, "%x:%x:%x:%x:%x:%x", &bytes[0], &bytes[1], &bytes[2],
               &bytes[3], &bytes[4], &bytes[5]) != 6)
        return -1;
    for (int index = 0; index < 6; ++index) {
        if (bytes[index] > 0xff)
            return -1;
        out[index] = (unsigned char)bytes[index];
    }
    return 0;
}

static double monotonic_seconds(void)
{
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return (double)now.tv_sec + (double)now.tv_nsec / 1e9;
}

static uint64_t monotonic_nanoseconds(void)
{
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return (uint64_t)now.tv_sec * 1000000000ULL + (uint64_t)now.tv_nsec;
}

static void sleep_until_ns(uint64_t target_ns)
{
    struct timespec target;
    target.tv_sec = (time_t)(target_ns / 1000000000ULL);
    target.tv_nsec = (long)(target_ns % 1000000000ULL);
    while (clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &target, NULL) == EINTR) {
    }
}

int main(int argc, char **argv)
{
    if (argc != 6 && argc != 7) {
        fprintf(stderr,
                "usage: %s IFACE SRC_MAC DST_MAC FRAME_LEN SECONDS [RATE_PPS]\n",
                argv[0]);
        return 2;
    }

    const char *iface = argv[1];
    unsigned char source[6];
    unsigned char destination[6];
    int frame_len = atoi(argv[4]);
    double seconds = atof(argv[5]);
    double rate_pps = (argc == 7) ? atof(argv[6]) : 0.0;

    if (parse_mac(argv[2], source) != 0 || parse_mac(argv[3], destination) != 0) {
        fprintf(stderr, "raw_flood: invalid MAC address\n");
        return 2;
    }
    if (frame_len < 60 || frame_len > MAX_FRAME) {
        fprintf(stderr, "raw_flood: FRAME_LEN must be 60..=%d\n", MAX_FRAME);
        return 2;
    }
    if (seconds <= 0) {
        fprintf(stderr, "raw_flood: SECONDS must be positive\n");
        return 2;
    }
    if (rate_pps < 0) {
        fprintf(stderr, "raw_flood: RATE_PPS must not be negative\n");
        return 2;
    }

    int ifindex = (int)if_nametoindex(iface);
    if (ifindex == 0) {
        fprintf(stderr, "raw_flood: interface %s not found: %s\n", iface,
                strerror(errno));
        return 2;
    }

    int sock = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
    if (sock < 0) {
        fprintf(stderr, "raw_flood: socket(AF_PACKET): %s\n", strerror(errno));
        return 1;
    }

    struct sockaddr_ll address;
    memset(&address, 0, sizeof(address));
    address.sll_family = AF_PACKET;
    address.sll_protocol = htons(ETH_P_ALL);
    address.sll_ifindex = ifindex;
    address.sll_halen = ETH_ALEN;
    memcpy(address.sll_addr, destination, ETH_ALEN);

    unsigned char frame[MAX_FRAME];
    memset(frame, 0x5a, sizeof(frame));
    memcpy(frame, destination, ETH_ALEN);
    memcpy(frame + ETH_ALEN, source, ETH_ALEN);
    frame[12] = 0x88;
    frame[13] = 0xb5;
    memcpy(frame + 14, MARKER, sizeof(MARKER) - 1);

    struct sigaction action;
    memset(&action, 0, sizeof(action));
    action.sa_handler = handle_signal;
    sigaction(SIGTERM, &action, NULL);
    sigaction(SIGINT, &action, NULL);

    const double deadline = monotonic_seconds() + seconds;
    const uint64_t schedule_base_ns = monotonic_nanoseconds();
    const uint64_t interval_ns =
        (rate_pps > 0) ? (uint64_t)(1000000000.0 / rate_pps + 0.5) : 0;
    uint64_t sent = 0;
    uint64_t send_errors = 0;

    while (!stop_requested) {
        ssize_t written = sendto(sock, frame, (size_t)frame_len, MSG_DONTWAIT,
                                 (struct sockaddr *)&address, sizeof(address));
        if (written < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK || errno == ENOBUFS) {
                ++send_errors;
                if (monotonic_seconds() >= deadline)
                    break;
                continue;
            }
            fprintf(stderr, "raw_flood: sendto: %s\n", strerror(errno));
            close(sock);
            return 1;
        }
        ++sent;
        if (interval_ns > 0 && !stop_requested) {
            sleep_until_ns(schedule_base_ns + (sent + 1) * interval_ns);
        }
        if ((sent & 0x3fff) == 0 && monotonic_seconds() >= deadline)
            break;
    }

    printf("raw_flood sent=%llu send_errors=%llu iface=%s frame_len=%d rate_pps=%.1f\n",
           (unsigned long long)sent, (unsigned long long)send_errors, iface,
           frame_len, rate_pps);
    close(sock);
    return 0;
}
