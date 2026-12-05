/*
 * Test-only output-filesystem-full companion for the P2 #10 pcapng isolation
 * case.
 *
 * The case puts one port's output pcapng on a genuinely small (4 MiB) tmpfs
 * and sends frames until the kernel returns ENOSPC from write(2). A test-owned
 * filler file occupies part of that tmpfs so the terminal metadata, which the
 * product derives as a sibling of the output file, still has room *after* the
 * failure has been proven. This fixture does not fake the failure: it only
 * waits for the real ENOSPC from the kernel on the target pcapng file, then
 * unlinks the test filler once, before returning the unchanged ENOSPC to the
 * product. That keeps the product code under test untouched while letting the
 * test observe the documented failure record (meta/stats/log) instead of a
 * meta file that cannot possibly fit on a completely full filesystem.
 *
 * It is inactive unless both NSMBIT_ENOSPC_TARGET (a substring of the output
 * pcapng path, normally its basename) and NSMBIT_ENOSPC_FREER (the filler path)
 * are set. It is never shipped.
 *
 * Build in CI only:
 *   cc -shared -fPIC -O2 -o pcapng_enospc.so tests/e2e/pcapng_enospc.c
 */

#define _GNU_SOURCE

#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

static const char *target;
static const char *freer;
static int released;

__attribute__((constructor))
static void init_enospc_fixture(void)
{
    target = getenv("NSMBIT_ENOSPC_TARGET");
    freer = getenv("NSMBIT_ENOSPC_FREER");
}

static void note(const char *text)
{
    size_t length = strlen(text);
    (void)syscall(SYS_write, STDERR_FILENO, text, length);
}

/* The write that failed must be the output pcapng, not the stats journal or
 * the metadata temporary file. Resolve the fd to its path and match the
 * caller-provided substring. */
static int fd_is_target(int fd)
{
    char link[64];
    char path[PATH_MAX];
    int length = snprintf(link, sizeof(link), "/proc/self/fd/%d", fd);
    if (length <= 0 || (size_t)length >= sizeof(link))
        return 0;
    ssize_t resolved = syscall(SYS_readlink, link, path, sizeof(path) - 1);
    if (resolved <= 0)
        return 0;
    path[resolved] = '\0';
    return strstr(path, target) != NULL;
}

ssize_t write(int fd, const void *buffer, size_t count)
{
    ssize_t result = (ssize_t)syscall(SYS_write, fd, buffer, count);
    if (result < 0 && errno == ENOSPC && target != NULL && freer != NULL
        && !released && fd_is_target(fd)) {
        if (__sync_bool_compare_and_swap(&released, 0, 1)) {
            if (unlink(freer) == 0)
                note("pcapng_enospc: kernel returned ENOSPC; released test filler\n");
            else
                note("pcapng_enospc: kernel returned ENOSPC; cannot release test filler\n");
        }
    }
    return result;
}
