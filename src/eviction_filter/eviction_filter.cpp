

#include <string.h>

#include "timestamp.h"
#include "dablooms.h"
#include "udp_helpers.h"
#include "ipv4_helpers.h"
#include "ipv6_helpers.h"
#include "eviction_filter.h"

struct eviction_filter_key
{
    // UDP
    uint16_t src_port; /* network order */
    uint16_t dst_port; /* network order */

    // IPv4 or IPv6
    union ip_address src_addr; /* network order */
    union ip_address dst_addr; /* network order */
} __attribute__((__packed__));

struct eviction_filter
{
    uint8_t enable;
    unsigned int capacity;
    double error_rate;
    int timeout_s;

    struct expiry_dablooms_handle *handle;
};

/******************************************************************************
 * Private API
 ******************************************************************************/

static void eviction_filter_key_reverse(struct eviction_filter_key *in, struct eviction_filter_key *out)
{
    memset(out, 0, sizeof(struct eviction_filter_key));
    out->src_port = in->dst_port;
    out->dst_port = in->src_port;
    out->src_addr = in->dst_addr;
    out->dst_addr = in->src_addr;
}

// return  0: success
// reutrn -1: error
static inline int packet_get_eviction_filter_key(const struct packet *packet, struct eviction_filter_key *key)
{
    const struct layer_record *l3_layer = packet_get_innermost_layer(packet, LAYER_TYPE_L3);
    if (l3_layer == NULL)
    {
        return -1;
    }
    const struct layer_record *l4_layer = packet_get_innermost_layer(packet, LAYER_TYPE_L4);
    if (l4_layer == NULL)
    {
        return -1;
    }
    if (l4_layer->type != LAYER_TYPE_UDP)
    {
        return -1;
    }

    memset(key, 0, sizeof(struct eviction_filter_key));
    if (l3_layer->type == LAYER_TYPE_IPV4)
    {
        const struct ip *iphdr = (const struct ip *)l3_layer->hdr_ptr;
        key->src_addr.v4 = ipv4_hdr_get_net_order_saddr(iphdr);
        key->dst_addr.v4 = ipv4_hdr_get_net_order_daddr(iphdr);
    }
    if (l3_layer->type == LAYER_TYPE_IPV6)
    {
        const struct ip6_hdr *iphdr = (const struct ip6_hdr *)l3_layer->hdr_ptr;
        key->src_addr.v6 = ipv6_hdr_get_net_order_saddr(iphdr);
        key->dst_addr.v6 = ipv6_hdr_get_net_order_daddr(iphdr);
    }

    const struct udphdr *udphdr = (const struct udphdr *)l4_layer->hdr_ptr;
    key->src_port = udp_hdr_get_net_order_sport(udphdr);
    key->dst_port = udp_hdr_get_net_order_dport(udphdr);

    return 0;
}

/******************************************************************************
 * Public API
 ******************************************************************************/

struct eviction_filter *eviction_filter_create(uint8_t enable, unsigned int capacity, double error_rate, int timeout_s)
{
    struct eviction_filter *filter = (struct eviction_filter *)calloc(1, sizeof(struct eviction_filter));
    if (filter == NULL)
    {
        return NULL;
    }

    filter->enable = enable;
    filter->capacity = capacity;
    filter->error_rate = error_rate;
    filter->timeout_s = timeout_s;

    if (filter->enable == 0)
    {
        return filter;
    }

    filter->handle = expiry_dablooms_init(filter->capacity, filter->error_rate, timestamp_get_sec(), filter->timeout_s);
    if (filter->handle == NULL)
    {
        free(filter);
        return NULL;
    }

    return filter;
}

void eviction_filter_destroy(struct eviction_filter *filter)
{
    if (filter)
    {
        if (filter->handle)
        {
            expiry_dablooms_destroy(filter->handle);
            filter->handle = NULL;
        }
        free(filter);
        filter = NULL;
    }
}

// return 1: found
// reutrn 0: no found
int eviction_filter_lookup(struct eviction_filter *filter, const struct packet *packet)
{
    if (filter->enable == 0)
    {
        return 0;
    }

    struct eviction_filter_key key;
    if (packet_get_eviction_filter_key(packet, &key) == -1)
    {
        return 0;
    }

    if (expiry_dablooms_search(filter->handle, (const char *)&key, sizeof(struct eviction_filter_key), timestamp_get_sec()) == 1)
    {
        return 1;
    }

    return 0;
}

void eviction_filter_add(struct eviction_filter *filter, const struct packet *packet)
{
    if (filter->enable == 0)
    {
        return;
    }

    struct eviction_filter_key key;
    if (packet_get_eviction_filter_key(packet, &key) == -1)
    {
        return;
    }
    expiry_dablooms_add(filter->handle, (const char *)&key, sizeof(struct eviction_filter_key), timestamp_get_sec());

    struct eviction_filter_key reverse_key;
    eviction_filter_key_reverse(&key, &reverse_key);
    expiry_dablooms_add(filter->handle, (const char *)&reverse_key, sizeof(struct eviction_filter_key), timestamp_get_sec());
}
