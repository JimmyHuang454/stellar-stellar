#ifndef _IP_FRAGMENT_H
#define _IP_FRAGMENT_H

#ifdef __cpluscplus
extern "C"
{
#endif

#include "packet.h"
#include "log.h"

#define IP_FRAGMENT_LOG_DEBUG(format, ...) LOG_DEBUG("ip_fragment", format, ##__VA_ARGS__)
#define IP_FRAGMENT_LOG_ERROR(format, ...) LOG_ERROR("ip_fragment", format, ##__VA_ARGS__)

/*
 * Return the number of fragmented packets, stored in the pkts_out array
 * Packets in the pkts_out array should be freed by calling the packet_free() function
 */
uint16_t ipv4_fragment_packet(struct packet *pkt_in, struct packet **pkts_out, uint16_t nb_pkts_out, uint16_t mtu_size);
uint16_t ipv6_fragment_packet(struct packet *pkt_in, struct packet **pkts_out, uint16_t nb_pkts_out, uint16_t mtu_size);

#ifdef __cpluscplus
}
#endif

#endif
