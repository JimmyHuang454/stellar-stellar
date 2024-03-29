#include <string.h>

#include "dablooms.h"
#include "udp_utils.h"
#include "ipv4_utils.h"
#include "ipv6_utils.h"
#include "evicted_session_filter.h"

struct evicted_session_filter
{
    uint8_t enable;
    struct expiry_dablooms_handle *dablooms;
};

/******************************************************************************
 * Private API
 ******************************************************************************/

static int check_options(const struct evicted_session_filter_options *opts)
{
    if (opts == NULL)
    {
        EVICTED_SESSION_FILTER_LOG_ERROR("invalid options");
        return -1;
    }

    if (opts->enable == 0)
    {
        return 0;
    }

    // UINT32_MAX = 4294967295
    if (opts->capacity == 0)
    {
        EVICTED_SESSION_FILTER_LOG_ERROR("invalid capacity: %u, supported range: [1, 4294967295]", opts->capacity);
        return -1;
    }

    if (opts->timeout < 1 || opts->timeout > 60000)
    {
        EVICTED_SESSION_FILTER_LOG_ERROR("invalid timeout: %u, supported range: [1, 60000]", opts->timeout);
        return -1;
    }

    if (opts->error_rate < 0.0 || opts->error_rate > 1.0)
    {
        EVICTED_SESSION_FILTER_LOG_ERROR("invalid error_rate: %f, supported range: [0.0, 1.0]", opts->error_rate);
        return -1;
    }

    return 0;
}

/******************************************************************************
 * Public API
 ******************************************************************************/

struct evicted_session_filter *evicted_session_filter_new(const struct evicted_session_filter_options *opts, uint64_t now)
{
    if (check_options(opts) == -1)
    {
        return NULL;
    }

    struct evicted_session_filter *filter = (struct evicted_session_filter *)calloc(1, sizeof(struct evicted_session_filter));
    if (filter == NULL)
    {
        return NULL;
    }

    filter->enable = opts->enable;
    if (filter->enable == 0)
    {
        return filter;
    }

    filter->dablooms = expiry_dablooms_new(opts->capacity, opts->error_rate, now, opts->timeout);
    if (filter->dablooms == NULL)
    {
        free(filter);
        return NULL;
    }

    return filter;
}

void evicted_session_filter_free(struct evicted_session_filter *filter)
{
    if (filter)
    {
        if (filter->dablooms)
        {
            expiry_dablooms_free(filter->dablooms);
            filter->dablooms = NULL;
        }
        free(filter);
        filter = NULL;
    }
}

// return 1: found
// reutrn 0: no found
int evicted_session_filter_lookup(struct evicted_session_filter *filter, const struct tuple6 *key, uint64_t now)
{
    if (filter->enable == 0)
    {
        return 0;
    }

    if (expiry_dablooms_search(filter->dablooms, (const char *)key, sizeof(struct tuple6), now) == 1)
    {
        return 1;
    }

    return 0;
}

void evicted_session_filter_add(struct evicted_session_filter *filter, const struct tuple6 *key, uint64_t now)
{
    if (filter->enable == 0)
    {
        return;
    }

    struct tuple6 reverse_key;
    tuple6_reverse(key, &reverse_key);

    expiry_dablooms_add(filter->dablooms, (const char *)key, sizeof(struct tuple6), now);
    expiry_dablooms_add(filter->dablooms, (const char *)&reverse_key, sizeof(struct tuple6), now);
}
