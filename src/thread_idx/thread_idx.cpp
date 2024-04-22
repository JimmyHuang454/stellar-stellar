#include "thread_idx.h"

static thread_local uint8_t __thread_id = 0;

uint8_t stellar_get_current_thread_index()
{
    return __thread_id;
}

void stellar_set_current_thread_index(uint8_t idx)
{
    __thread_id = idx;
}
