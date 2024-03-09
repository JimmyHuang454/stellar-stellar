#include <string.h>

#include "dablooms.h"
#include "udp_utils.h"
#include "ipv4_utils.h"
#include "ipv6_utils.h"
#include "evicted_session_filter.h"

struct evicted_session_filter
{
    struct evicted_session_filter_options opts;
    struct expiry_dablooms_handle *dablooms;
};

/******************************************************************************
 * Public API
 ******************************************************************************/

struct evicted_session_filter *evicted_session_filter_new(const struct evicted_session_filter_options *opts, uint64_t now_sec)
{
    struct evicted_session_filter *filter = (struct evicted_session_filter *)calloc(1, sizeof(struct evicted_session_filter));
    if (filter == NULL)
    {
        return NULL;
    }
    memcpy(&filter->opts, opts, sizeof(struct evicted_session_filter_options));

    if (filter->opts.enable == 0)
    {
        return filter;
    }

    filter->dablooms = expiry_dablooms_new(filter->opts.capacity, filter->opts.error_rate, now_sec, filter->opts.timeout_sec);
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
int evicted_session_filter_lookup(struct evicted_session_filter *filter, const struct tuple6 *key, uint64_t now_sec)
{
    if (filter->opts.enable == 0)
    {
        return 0;
    }

    if (expiry_dablooms_search(filter->dablooms, (const char *)key, sizeof(struct tuple6), now_sec) == 1)
    {
        return 1;
    }

    return 0;
}

void evicted_session_filter_add(struct evicted_session_filter *filter, const struct tuple6 *key, uint64_t now_sec)
{
    if (filter->opts.enable == 0)
    {
        return;
    }

    struct tuple6 reverse_key;
    tuple6_reverse(key, &reverse_key);

    expiry_dablooms_add(filter->dablooms, (const char *)key, sizeof(struct tuple6), now_sec);
    expiry_dablooms_add(filter->dablooms, (const char *)&reverse_key, sizeof(struct tuple6), now_sec);
}
