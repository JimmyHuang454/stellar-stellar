#pragma once

#ifdef __cplusplus
extern "C"
{
#endif

#include <stdint.h>

struct id_generator_options
{
    uint8_t snowflake_worker_id_base;
    uint8_t snowflake_worker_id_offset;
};

// return  0: success
// return -1: failed
int id_generator_init(const struct id_generator_options *opts);
uint64_t id_generator_alloc(uint64_t now_sec);

#ifdef __cplusplus
}
#endif
