#pragma once

#ifdef __cplusplus
extern "C"
{
#endif

#include <stdint.h>
#include <stdio.h>

void hexdump_to_fd(int fd, uint32_t idx, const char *data, uint16_t len);

#ifdef __cplusplus
}
#endif
