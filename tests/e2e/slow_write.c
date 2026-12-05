/*
 * Test-only slow output-device simulator for the P2 #4 regression.
 *
 * The bounded 250ms shutdown drain only leaves records behind when the output
 * cannot absorb the ring backlog in time. GitHub-hosted runners write to tmpfs
 * or fast local storage, so the natural device is too fast to reproduce the
 * boundary deterministically. This LD_PRELOAD fixture adds a fixed delay to
 * write(2) calls on regular files only (pcapng, stats and meta); pipes and
 * terminals are untouched, so the harness and the screen output are not
 * slowed. The product code under test is not modified and every write still
 * actually reaches the kernel.
 *
 * The delay is inactive unless NSMBIT_SLOW_WRITE_US is set, so the same
 * library is safe to preload elsewhere. It is never shipped.
 *
 * Build in CI only:
 *   cc -shared -fPIC -O2 -o slow_write.so tests/e2e/slow_write.c
 */

#define _GNU_SOURCE

#include <stdlib.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

static long delay_us = -1;

__attribute__((constructor))
static void init_delay(void)
{
    const char *value = getenv("NSMBIT_SLOW_WRITE_US");
    if (value != NULL)
        delay_us = strtol(value, NULL, 10);
}

ssize_t write(int fd, const void *buffer, size_t count)
{
    if (delay_us > 0) {
        struct stat status;
        if (syscall(SYS_fstat, fd, &status) == 0
            && S_ISREG(status.st_mode)) {
            usleep((useconds_t)delay_us);
        }
    }
    return (ssize_t)syscall(SYS_write, fd, buffer, count);
}
