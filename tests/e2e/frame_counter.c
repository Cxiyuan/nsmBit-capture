/* Test-only aggregate-veth frame counter for the stage-4 throughput record.
 *
 * The Python receiver is fine for exact frame accounting but tops out well
 * below a 1 Gbit/s frame rate with two aggregate veths. This tiny C program
 * only counts frames (and bytes) that match an ethertype, so the measurement
 * of "how many copies did each engine veth actually carry" is not limited by
 * Python scheduling. It is never shipped and never part of the probe.
 *
 * Usage: frame_counter IFACE [--ethertype 0x88B5] [--duration SECONDS]
 *
 * It prints a `ready` line once the packet socket is bound, then counts until
 * SIGTERM/SIGINT or the optional duration. The final line is:
 *   frame_counter iface=... frames=N bytes=M total=K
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
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#define RECEIVE_BUFFER (64 * 1024 * 1024)

static volatile sig_atomic_t stop_requested = 0;

static void handle_signal(int signum)
{
    (void)signum;
    stop_requested = 1;
}

static uint64_t monotonic_nanoseconds(void)
{
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return (uint64_t)now.tv_sec * 1000000000ULL + (uint64_t)now.tv_nsec;
}

static int parse_u16(const char *text, uint16_t *out)
{
    char *end = NULL;
    unsigned long value = strtoul(text, &end, 0);
    if (end == text || *end != '\0' || value > 0xFFFF)
        return -1;
    *out = (uint16_t)value;
    return 0;
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        fprintf(stderr, "usage: %s IFACE [--ethertype 0x88B5] [--duration SECONDS]\n",
                argv[0]);
        return 2;
    }

    const char *iface = argv[1];
    uint16_t ethertype = 0x88B5;
    double duration = 0.0;

    for (int index = 2; index < argc; ++index) {
        if (strcmp(argv[index], "--ethertype") == 0 && index + 1 < argc) {
            if (parse_u16(argv[++index], &ethertype) != 0) {
                fprintf(stderr, "frame_counter: invalid ethertype\n");
                return 2;
            }
        } else if (strcmp(argv[index], "--duration") == 0 && index + 1 < argc) {
            duration = atof(argv[++index]);
        } else {
            fprintf(stderr, "frame_counter: unknown argument %s\n", argv[index]);
            return 2;
        }
    }

    int ifindex = (int)if_nametoindex(iface);
    if (ifindex == 0) {
        fprintf(stderr, "frame_counter: interface %s not found: %s\n", iface,
                strerror(errno));
        return 2;
    }

    int sock = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
    if (sock < 0) {
        fprintf(stderr, "frame_counter: socket(AF_PACKET): %s\n", strerror(errno));
        return 1;
    }

    int buffer = RECEIVE_BUFFER;
    if (setsockopt(sock, SOL_SOCKET, SO_RCVBUFFORCE, &buffer, sizeof(buffer)) != 0)
        (void)setsockopt(sock, SOL_SOCKET, SO_RCVBUF, &buffer, sizeof(buffer));

    struct sockaddr_ll bind_address;
    memset(&bind_address, 0, sizeof(bind_address));
    bind_address.sll_family = AF_PACKET;
    bind_address.sll_protocol = htons(ETH_P_ALL);
    bind_address.sll_ifindex = ifindex;
    if (bind(sock, (struct sockaddr *)&bind_address, sizeof(bind_address)) != 0) {
        fprintf(stderr, "frame_counter: bind: %s\n", strerror(errno));
        close(sock);
        return 1;
    }

    struct timeval timeout;
    timeout.tv_sec = 1;
    timeout.tv_usec = 0;
    (void)setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));

    struct sigaction action;
    memset(&action, 0, sizeof(action));
    action.sa_handler = handle_signal;
    sigaction(SIGTERM, &action, NULL);
    sigaction(SIGINT, &action, NULL);

    printf("ready iface=%s ethertype=0x%04x\n", iface, ethertype);
    fflush(stdout);

    const uint64_t deadline =
        (duration > 0) ? monotonic_nanoseconds() + (uint64_t)(duration * 1e9) : 0;
    uint64_t frames = 0;
    uint64_t bytes = 0;
    uint64_t total = 0;
    unsigned char frame[65536];

    while (!stop_requested) {
        ssize_t length = recv(sock, frame, sizeof(frame), 0);
        if (length < 0) {
            if (errno == EINTR)
                continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                if (deadline != 0 && monotonic_nanoseconds() >= deadline)
                    break;
                continue;
            }
            fprintf(stderr, "frame_counter: recv: %s\n", strerror(errno));
            break;
        }
        ++total;
        if (length >= 14) {
            uint16_t kind = (uint16_t)((frame[12] << 8) | frame[13]);
            if (kind == ethertype) {
                ++frames;
                bytes += (uint64_t)length;
            }
        }
        if (deadline != 0 && monotonic_nanoseconds() >= deadline)
            break;
    }

    printf("frame_counter iface=%s frames=%llu bytes=%llu total=%llu\n", iface,
           (unsigned long long)frames, (unsigned long long)bytes,
           (unsigned long long)total);
    close(sock);
    return 0;
}
