#ifndef _EVICTED_SESSION_FILTER_H_
#define _EVICTED_SESSION_FILTER_H_

#ifdef __cpluscplus
extern "C"
{
#endif

#include "log.h"
#include "tuple.h"

#define EVICTED_SESSION_FILTER_LOG_ERROR(format, ...) LOG_ERROR("evicted session filter", format, ##__VA_ARGS__)

struct evicted_session_filter_options
{
    uint8_t enable;
    uint32_t capacity; // range: [1, 4294967295] (UINT32_MAX = 4294967295)
    uint32_t timeout;  // range: [1, 60000]
    double error_rate; // range: [0.0, 1.0]
};

struct evicted_session_filter *evicted_session_filter_new(const struct evicted_session_filter_options *opts, uint64_t now);
void evicted_session_filter_free(struct evicted_session_filter *filter);

// return 1: found
// reutrn 0: no found
int evicted_session_filter_lookup(struct evicted_session_filter *filter, const struct tuple6 *key, uint64_t now);
void evicted_session_filter_add(struct evicted_session_filter *filter, const struct tuple6 *key, uint64_t now);

#ifdef __cpluscplus
}
#endif

#endif
