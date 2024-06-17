#include <assert.h>

#include "stellar/tunnel.h"
#include "packet_priv.h"
#include "packet_utils.h"

static void layers_to_tunnel(const struct raw_layer *curr, const struct raw_layer *next1, const struct raw_layer *next2, struct tunnel *out)
{
    assert(curr);

    // GRE tunnel
    if (next1 && next1->proto == LAYER_PROTO_GRE)
    {
        out->type = TUNNEL_GRE;
        out->used = 2;
        layer_convert(curr, &out->layers[0]);
        layer_convert(next1, &out->layers[1]);
        return;
    }

    // GTP tunnel
    if (next1 && next1->proto == LAYER_PROTO_UDP && next2 && next2->proto == LAYER_PROTO_GTPV1_U)
    {
        out->type = TUNNEL_GTP;
        out->used = 3;
        layer_convert(curr, &out->layers[0]);
        layer_convert(next1, &out->layers[1]);
        layer_convert(next2, &out->layers[2]);
        return;
    }

    // IP tunnel
    if (next1 && (next1->proto == LAYER_PROTO_IPV4 || next1->proto == LAYER_PROTO_IPV6))
    {
        out->type = curr->proto == LAYER_PROTO_IPV4 ? TUNNEL_IPV4 : TUNNEL_IPV6;
        out->used = 1;
        layer_convert(curr, &out->layers[0]);
        return;
    }

    // none tunnel
    out->type = TUNNEL_NONE;
    layer_convert(curr, &out->layers[out->used++]);
    if (next1 && (next1->proto == LAYER_PROTO_TCP || next1->proto == LAYER_PROTO_UDP))
    {
        layer_convert(next1, &out->layers[out->used++]);
    }
    return;
}

int packet_get_tunnel_count(const struct packet *pkt)
{
    int count = 0;
    int used = packet_get_layer_count(pkt);
    const struct raw_layer *curr = NULL;

    for (int i = 0; i < used; i++)
    {
        curr = packet_get_raw_layer(pkt, i);
        if (curr->proto == LAYER_PROTO_IPV4 || curr->proto == LAYER_PROTO_IPV6)
        {
            count++;
        }
    }

    return count;
}

// return  0: success 
// return -1: failed
int packet_get_tunnel(const struct packet *pkt, int idx, struct tunnel *out)
{
    int count = 0;
    int used = packet_get_layer_count(pkt);
    const struct raw_layer *curr = NULL;
    const struct raw_layer *next1 = NULL;
    const struct raw_layer *next2 = NULL;
    memset(out, 0, sizeof(struct tunnel));

    for (int i = 0; i < used; i++)
    {
        curr = packet_get_raw_layer(pkt, i);
        next1 = packet_get_raw_layer(pkt, i + 1);
        next2 = packet_get_raw_layer(pkt, i + 2);

        if (curr->proto == LAYER_PROTO_IPV4 || curr->proto == LAYER_PROTO_IPV6)
        {
            if (count == idx)
            {
                layers_to_tunnel(curr, next1, next2, out);
                return 0;
            }

            count++;
        }
    }

    return -1;
}
