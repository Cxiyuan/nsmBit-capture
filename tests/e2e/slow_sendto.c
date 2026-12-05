/* Test-only slow AF_PACKET send path for the stage-4 backpressure scenario.
 *
 * The product's veth sender thread performs one real sendto(2) per frame. On a
 * fast veth the kernel drains it immediately, so a deliberately small bounded
 * queue is hard to fill deterministically on a hosted runner. This fixture
 * delays only sendto(2) calls whose destination is AF_PACKET, then calls the
 * real libc function unchanged. It never fakes EAGAIN, never fails a send and
 * never touches captured bytes, so the product's bounded queue, non-blocking
 * enqueue and queue_dropped accounting all run exactly as shipped.
 *
 * Build: cc -shared -fPIC -O2 -o slow_sendto.so slow_sendto.c -ldl
 * Use:   LD_PRELOAD=... NSMBIT_SLOW_SENDTO_US=5000 nsmbit capture ...
 */

#define _GNU_SOURCE

#include <dlfcn.h>
#include <stddef.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

typedef ssize_t (*sendto_fn)(int, const void *, size_t, int,
                             const struct sockaddr *, socklen_t);

static sendto_fn real_sendto = NULL;
static long slow_microseconds = -1;

ssize_t sendto(int fd, const void *buffer, size_t length, int flags,
               const struct sockaddr *destination, socklen_t address_length)
{
    if (real_sendto == NULL)
        real_sendto = (sendto_fn)dlsym(RTLD_NEXT, "sendto");

    if (slow_microseconds < 0) {
        const char *text = getenv("NSMBIT_SLOW_SENDTO_US");
        slow_microseconds = (text != NULL) ? strtol(text, NULL, 10) : 0;
        if (slow_microseconds < 0)
            slow_microseconds = 0;
    }

    if (slow_microseconds > 0 && destination != NULL &&
        destination->sa_family == AF_PACKET) {
        struct timespec delay;
        delay.tv_sec = slow_microseconds / 1000000L;
        delay.tv_nsec = (slow_microseconds % 1000000L) * 1000L;
        while (nanosleep(&delay, &delay) != 0) {
        }
    }

    return real_sendto(fd, buffer, length, flags, destination, address_length);
}
