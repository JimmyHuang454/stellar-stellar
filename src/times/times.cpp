#include <time.h>

#include "times.h"

// 1  s = 1000 ms
// 1 ms = 1000 us
// 1 us = 1000 ns

/*
 * The maximum number of seconds that can be stored in the time_t value is 2147483647 –- a little over 68 years.
 *
 * struct timespec
 * {
 *     time_t tv_sec; // seconds
 *     long tv_nsec;  // nanoseconds
 * };
 */

/*
 * CLOCK_MONOTONIC
 *
 * On Linux, that point corresponds to the number of sec‐
 * onds that the system has been running since it was booted.
 *
 * The CLOCK_MONOTONIC clock is not affected by discontinuous
 * jumps in the system time (e.g., if the system administrator
 * manually changes the clock), but is affected by the incremen‐
 * tal adjustments performed by adjtime(3) and NTP.
 */

#define TIMESPEC_TO_MSEC(ts) ((ts).tv_sec * 1000 + (ts).tv_nsec / 1000000)
#define TIMESPEC_TO_SEC(ts) ((ts).tv_sec + (ts).tv_nsec / 1000000000)

uint64_t stellar_get_monotonic_time_sec()
{
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC_COARSE, &now);

    return TIMESPEC_TO_SEC(now);
}

uint64_t stellar_get_monotonic_time_msec()
{
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC_COARSE, &now);

    return TIMESPEC_TO_MSEC(now);
}

uint64_t stellar_get_real_time_sec()
{
    struct timespec now;
    clock_gettime(CLOCK_REALTIME_COARSE, &now);

    return TIMESPEC_TO_SEC(now);
}

uint64_t stellar_get_real_time_msec()
{
    struct timespec now;
    clock_gettime(CLOCK_REALTIME_COARSE, &now);

    return TIMESPEC_TO_MSEC(now);
}
