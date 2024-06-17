#ifndef _TUNNEL_H
#define _TUNNEL_H

#ifdef __cplusplus
extern "C"
{
#endif

#include <stdint.h>
#include "layer.h"

enum tunnel_type
{
    // none tunnel
    TUNNEL_NONE = 0, // contain layers: IPv4 + TCP
                     // contain layers: IPv4 + UDP
                     // contain layers: IPv4
                     // contain layers: IPv6 + TCP
                     // contain layers: IPv6 + UDP
                     // contain layers: IPv6

    // GRE tunnel
    TUNNEL_GRE, // contain layers: IPv4 + GRE
                // contain layers: IPv6 + GRE

    // GTP tunnel
    TUNNEL_GTP, // contain layers: IPv4 + UDP + GTP
                // contain layers: IPv6 + UDP + GTP

    // IP tunnel
    TUNNEL_IPV4, // contain layers: IPv4, (next inner layer must be IPv4 / IPv6)
    TUNNEL_IPV6, // contain layers: IPv6, (next inner layer must be IPv4 / IPv6)
};

#define MAX_LAYERS_PER_TUNNEL 3
struct tunnel
{
    enum tunnel_type type;

    int used;
    struct layer layers[MAX_LAYERS_PER_TUNNEL];
};

int packet_get_tunnel_count(const struct packet *pkt);
// return  0: success 
// return -1: failed
int packet_get_tunnel(const struct packet *pkt, int idx, struct tunnel *out);

#define PACKET_FOREACH_TUNNEL_INORDER(pkt, tunnel) \
    for (int i = 0; i < packet_get_tunnel_count(pkt) && packet_get_tunnel(pkt, i, &tunnel) == 0; i++)

#define PACKET_FOREACH_TUNNEL_REVERSE(pkt, tunnel) \
    for (int i = packet_get_tunnel_count(pkt) - 1; i >= 0 && packet_get_tunnel(pkt, i, &tunnel) == 0; i--)

#define PACKET_GETALL_TUNNELS(pkt, tunnels)                                                  \
    {                                                                                        \
        int num = MIN(packet_get_tunnel_count(pkt), (sizeof(tunnels) / sizeof(tunnels[0]))); \
        for (int i = 0; i < num && packet_get_tunnel(pkt, i, &tunnels[i]) == 0; i++)         \
            /* void */;                                                                      \
        return num;                                                                          \
    }

#ifdef __cplusplus
}
#endif

#endif
