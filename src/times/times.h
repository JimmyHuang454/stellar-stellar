#ifndef _TIMES_H
#define _TIMES_H

#ifdef __cplusplus
extern "C"
{
#endif

#include <stdint.h>

void stellar_update_time_cache();

uint64_t stellar_get_monotonic_time_sec();
uint64_t stellar_get_monotonic_time_msec();

uint64_t stellar_get_real_time_sec();
uint64_t stellar_get_real_time_msec();

#ifdef __cplusplus
}
#endif

#endif
