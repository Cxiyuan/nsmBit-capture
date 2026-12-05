/*
 * Test-only CPU-pressure fixture for the aggregate CPU hard limit.
 *
 * The product has no "pretend to burn CPU" switch and a clean capture stays
 * below two cores, so the multi-port aggregate CPU guard cannot be exercised
 * by traffic alone. This LD_PRELOAD constructor starts several detached busy
 * threads before main(); read_process_cpu_seconds() accounts them because it
 * sums the whole process (utime + stime), so the real monitor, the real
 * three-sample rule and the real safe-stop path run unchanged.
 *
 * The fixture is inactive unless NSMBIT_CPU_PRESSURE is set. It is never
 * shipped.
 *
 * Build in CI only:
 *   cc -shared -fPIC -O2 -pthread -o cpu_pressure.so tests/e2e/cpu_pressure.c
 */

#define _GNU_SOURCE

#include <pthread.h>
#include <stdlib.h>
#include <unistd.h>

#define PRESSURE_THREADS 6

static void *burn_cpu(void *argument)
{
    volatile unsigned long counter = 0;
    (void)argument;
    for (;;) {
        ++counter;
        __asm__ __volatile__("" ::: "memory");
    }
    return NULL;
}

__attribute__((constructor))
static void start_pressure(void)
{
    if (getenv("NSMBIT_CPU_PRESSURE") == NULL)
        return;
    for (int index = 0; index < PRESSURE_THREADS; ++index) {
        pthread_t thread;
        if (pthread_create(&thread, NULL, burn_cpu, NULL) == 0)
            pthread_detach(thread);
    }
}
