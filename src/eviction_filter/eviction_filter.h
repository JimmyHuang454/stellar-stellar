#ifndef _EVICTION_FILTER_H
#define _EVICTION_FILTER_H

#ifdef __cpluscplus
extern "C"
{
#endif

// Eviction Filter Only for UDP Packet

#include "packet.h"

struct eviction_filter *eviction_filter_create(uint8_t enable, unsigned int capacity, double error_rate, int timeout_s);
void eviction_filter_destroy(struct eviction_filter *filter);

// return 1: found
// reutrn 0: no found
int eviction_filter_lookup(struct eviction_filter *filter, const struct packet *packet);
void eviction_filter_add(struct eviction_filter *filter, const struct packet *packet);

#ifdef __cpluscplus
}
#endif

#endif
