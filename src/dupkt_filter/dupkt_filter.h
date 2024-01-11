#ifndef _DUPKT_FILTER_H
#define _DUPKT_FILTER_H

#ifdef __cpluscplus
extern "C"
{
#endif

// Duplicated Packet Filter for IPv4-based TCP Packet

#include "packet.h"

struct dupkt_filter *dupkt_filter_create(uint8_t enable, unsigned int capacity, double error_rate, int timeout_s);
void dupkt_filter_destroy(struct dupkt_filter *filter);

// return 1: found
// reutrn 0: no found
int dupkt_filter_search(struct dupkt_filter *filter, const struct packet *packet);
void dupkt_filter_add(struct dupkt_filter *filter, const struct packet *packet);

#ifdef __cpluscplus
}
#endif

#endif
