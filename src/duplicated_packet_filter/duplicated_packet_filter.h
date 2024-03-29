#ifndef _DUPLICATED_PACKET_H_
#define _DUPLICATED_PACKET_H_

#ifdef __cpluscplus
extern "C"
{
#endif

// Duplicated Packet Filter for IPv4-Based TCP Packet

#include "log.h"
#include "packet.h"

#define DUPLICATED_PACKET_FILTER_LOG_ERROR(format, ...) LOG_ERROR("duplicated packet filter", format, ##__VA_ARGS__)

struct duplicated_packet_filter_options
{
    uint8_t enable;
    uint32_t capacity; // range: [1, 4294967295] (UINT32_MAX = 4294967295)
    uint32_t timeout;  // range: [1, 60000]
    double error_rate; // range: [0.0, 1.0]
};

struct duplicated_packet_filter;
struct duplicated_packet_filter *duplicated_packet_filter_new(const struct duplicated_packet_filter_options *opts, uint64_t now);
void duplicated_packet_filter_free(struct duplicated_packet_filter *filter);

// return 1: found
// reutrn 0: no found
int duplicated_packet_filter_lookup(struct duplicated_packet_filter *filter, const struct packet *pkt, uint64_t now);
void duplicated_packet_filter_add(struct duplicated_packet_filter *filter, const struct packet *pkt, uint64_t now);

#ifdef __cpluscplus
}
#endif

#endif
