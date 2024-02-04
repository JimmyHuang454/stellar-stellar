#include "ip_fragment.h"

/*
 * Return the number of fragmented packets, stored in the pkts_out array
 * Packets in the pkts_out array should be freed by calling the packet_free() function
 */

uint16_t ipv4_fragment_packet(struct packet *pkt_in, struct packet **pkts_out, uint16_t nb_pkts_out, uint16_t mtu_size)
{
    if (pkt_in == NULL || pkts_out == NULL || nb_pkts_out == 0)
    {
        IP_FRAGMENT_LOG_ERROR("invalid input parameters");
        return 0;
    }

    // TODO

    return 0;
}

uint16_t ipv6_fragment_packet(struct packet *pkt_in, struct packet **pkts_out, uint16_t nb_pkts_out, uint16_t mtu_size)
{
    if (pkt_in == NULL || pkts_out == NULL || nb_pkts_out == 0)
    {
        IP_FRAGMENT_LOG_ERROR("invalid input parameters");
        return 0;
    }

    // TODO

    return 0;
}