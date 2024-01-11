#include <string.h>

#include "timestamp.h"
#include "dablooms.h"
#include "tcp_helpers.h"
#include "ipv4_helpers.h"
#include "dupkt_filter.h"

struct dupkt_filter_key
{
    // TCP
    uint32_t seq;
    uint32_t ack;
    uint16_t src_port; /* network order */
    uint16_t dst_port; /* network order */
    uint16_t l4_checksum;

    // IPv4
    uint16_t ip_id;
    struct in_addr src_addr; /* network order */
    struct in_addr dst_addr; /* network order */
} __attribute__((__packed__));

struct dupkt_filter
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

// return  0: success
// reutrn -1: error
static inline int packet_get_dupkt_filter_key(const struct packet *packet, struct dupkt_filter_key *key)
{
    const struct layer_record *ipv4_layer = packet_get_innermost_layer(packet, LAYER_TYPE_IPV4);
    if (ipv4_layer == NULL)
    {
        return -1;
    }
    const struct layer_record *tcp_layer = packet_get_innermost_layer(packet, LAYER_TYPE_TCP);
    if (tcp_layer == NULL)
    {
        return -1;
    }

    memset(key, 0, sizeof(struct dupkt_filter_key));

    const struct ip *iphdr = (const struct ip *)ipv4_layer->hdr_ptr;
    key->ip_id = ipv4_hdr_get_ipid(iphdr);
    key->src_addr = ipv4_hdr_get_net_order_saddr(iphdr);
    key->dst_addr = ipv4_hdr_get_net_order_daddr(iphdr);

    const struct tcphdr *tcphdr = (const struct tcphdr *)tcp_layer->hdr_ptr;
    key->seq = tcp_hdr_get_seq(tcphdr);
    key->ack = tcp_hdr_get_ack(tcphdr);
    key->src_port = tcp_hdr_get_net_order_sport(tcphdr);
    key->dst_port = tcp_hdr_get_net_order_dport(tcphdr);
    key->l4_checksum = tcp_hdr_get_checksum(tcphdr);

    return 0;
}

/******************************************************************************
 * Public API
 ******************************************************************************/

struct dupkt_filter *dupkt_filter_create(uint8_t enable, unsigned int capacity, double error_rate, int timeout_s)
{
    struct dupkt_filter *filter = (struct dupkt_filter *)calloc(1, sizeof(struct dupkt_filter));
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

void dupkt_filter_destroy(struct dupkt_filter *filter)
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
int dupkt_filter_lookup(struct dupkt_filter *filter, const struct packet *packet)
{
    if (filter->enable == 0)
    {
        return 0;
    }

    struct dupkt_filter_key key;
    if (packet_get_dupkt_filter_key(packet, &key) == -1)
    {
        return 0;
    }

    if (expiry_dablooms_search(filter->handle, (const char *)&key, sizeof(struct dupkt_filter_key), timestamp_get_sec()) == 1)
    {
        return 1;
    }

    return 0;
}

void dupkt_filter_add(struct dupkt_filter *filter, const struct packet *packet)
{
    if (filter->enable == 0)
    {
        return;
    }

    struct dupkt_filter_key key;
    if (packet_get_dupkt_filter_key(packet, &key) == -1)
    {
        return;
    }

    expiry_dablooms_add(filter->handle, (const char *)&key, sizeof(struct dupkt_filter_key), timestamp_get_sec());
}
