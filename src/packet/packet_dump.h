#pragma once

#ifdef __cplusplus
extern "C"
{
#endif

#include <stdint.h>

// return  0: success
// return -1: failed
int packet_dump(const char *file, const char *data, uint16_t len);

#ifdef __cplusplus
}
#endif
