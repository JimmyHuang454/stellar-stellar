#ifndef _EVICTED_SESSION_FILTER_H_
#define _EVICTED_SESSION_FILTER_H_

#ifdef __cpluscplus
extern "C"
{
#endif

#include "tuple.h"

struct evicted_session_filter_options
{
    uint8_t enable;
    uint32_t capacity;
    uint32_t timeout_sec;
    double error_rate;
};

struct evicted_session_filter *evicted_session_filter_new(const struct evicted_session_filter_options *opts, uint64_t now_sec);
void evicted_session_filter_free(struct evicted_session_filter *filter);

// return 1: found
// reutrn 0: no found
int evicted_session_filter_lookup(struct evicted_session_filter *filter, const struct tuple6 *key, uint64_t now_sec);
void evicted_session_filter_add(struct evicted_session_filter *filter, const struct tuple6 *key, uint64_t now_sec);

#ifdef __cpluscplus
}
#endif

#endif
