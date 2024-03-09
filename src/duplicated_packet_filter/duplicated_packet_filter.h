#ifndef _DUPLICATED_PACKET_H_
#define _DUPLICATED_PACKET_H_

#ifdef __cpluscplus
extern "C"
{
#endif

// Duplicated Packet Filter for IPv4-Based TCP Packet

#include "packet.h"

struct duplicated_packet_filter_options
{
    uint8_t enable;
    uint32_t capacity;
    uint32_t timeout_sec;
    double error_rate;
};

struct duplicated_packet_filter;

struct duplicated_packet_filter *duplicated_packet_filter_new(const struct duplicated_packet_filter_options *opts, uint64_t now_sec);
void duplicated_packet_filter_free(struct duplicated_packet_filter *filter);

// return 1: found
// reutrn 0: no found
int duplicated_packet_filter_lookup(struct duplicated_packet_filter *filter, const struct packet *pkt, uint64_t now_sec);
void duplicated_packet_filter_add(struct duplicated_packet_filter *filter, const struct packet *pkt, uint64_t now_sec);

#ifdef __cpluscplus
}
#endif

#endif
