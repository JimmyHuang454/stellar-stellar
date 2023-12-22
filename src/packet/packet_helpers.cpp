#include <stdlib.h>
#include <string.h>
#include <arpa/inet.h>
#include <netinet/ip.h>
#include <netinet/ip6.h>
#define __FAVOR_BSD 1
#include <netinet/tcp.h>
#include <netinet/udp.h>

#include "packet_helpers.h"
#include "tcp_helpers.h"
#include "udp_helpers.h"

/******************************************************************************
 * Private API
 ******************************************************************************/

static bool ipv4_is_fragment(const struct ip *ip_hdr, uint16_t hdr_len)
{
    if ((ntohs(ip_hdr->ip_off) & IP_MF) || (ntohs(ip_hdr->ip_off) & IP_OFFMASK))
    {
        return true;
    }
    else
    {
        return false;
    }
}

static bool ipv6_is_fragment(const struct ip6_hdr *ip6_hdr, uint16_t hdr_len)
{
    uint8_t next_hdr = ip6_hdr->ip6_nxt;
    if (next_hdr == IPPROTO_FRAGMENT)
    {
        return true;
    }
    else
    {
        return false;
    }
}

/******************************************************************************
 * Public API
 ******************************************************************************/

// metadata
struct metadata *metadata_dup(const struct metadata *metadata)
{
    if (metadata == NULL)
    {
        return NULL;
    }

    struct metadata *metadata_dup = (struct metadata *)calloc(1, sizeof(struct metadata));
    if (metadata_dup == NULL)
    {
        return NULL;
    }

    memcpy(metadata_dup, metadata, sizeof(struct metadata));

    return metadata_dup;
}

void metadata_free(struct metadata *metadata)
{
    if (metadata)
    {
        free(metadata);
        metadata = NULL;
    }
}

void packet_set0_metadata(struct packet *pkt, const struct metadata *metadata)
{
    pkt->user_data = (const void *)metadata;
}

const struct metadata *packet_get0_metadata(const struct packet *pkt)
{
    return (const struct metadata *)pkt->user_data;
}

// packet
struct packet *packet_dup(const struct packet *pkt)
{
    if (pkt == NULL)
    {
        return NULL;
    }

    struct packet *pkt_dup = (struct packet *)calloc(1, sizeof(struct packet));
    if (pkt_dup == NULL)
    {
        return NULL;
    }

    memcpy(pkt_dup, pkt, sizeof(struct packet));

    if (pkt->data_len)
    {
        pkt_dup->data_ptr = (const char *)calloc(1, pkt->data_len);
        if (pkt_dup->data_ptr == NULL)
        {
            free(pkt_dup);
            return NULL;
        }
        memcpy((char *)pkt_dup->data_ptr, pkt->data_ptr, pkt->data_len);

        for (int8_t i = 0; i < pkt->layers_used; i++)
        {
            pkt_dup->layers[i].hdr_ptr = pkt_dup->data_ptr + pkt->layers[i].hdr_offset;
            pkt_dup->layers[i].pld_ptr = pkt_dup->data_ptr + pkt->layers[i].hdr_offset + pkt->layers[i].hdr_len;
        }
    }

    return pkt_dup;
}

void packet_free(struct packet *pkt)
{
    if (pkt)
    {
        if (pkt->data_ptr)
        {
            free((char *)pkt->data_ptr);
            pkt->data_ptr = NULL;
        }
        free(pkt);
        pkt = NULL;
    }
}

// packet
uint64_t packet_get_zone_id(const struct packet *pkt)
{
    return pkt->zone_id;
}

uint16_t packet_get_raw_len(const struct packet *pkt)
{
    return pkt->data_len;
}

const char *packet_get0_raw_data(const struct packet *pkt)
{
    return pkt->data_ptr;
}

bool paket_is_fragment(const struct packet *pkt)
{
    for (int8_t i = 0; i < pkt->layers_used; i++)
    {
        if (pkt->layers[i].type == LAYER_TYPE_IPV4)
        {
            struct ip *ip_hdr = (struct ip *)pkt->layers[i].hdr_ptr;
            uint16_t hdr_len = pkt->layers[i].hdr_len;
            if (ipv4_is_fragment(ip_hdr, hdr_len))
            {
                return true;
            }
        }

        if (pkt->layers[i].type == LAYER_TYPE_IPV6)
        {
            struct ip6_hdr *ip6_hdr = (struct ip6_hdr *)pkt->layers[i].hdr_ptr;
            uint16_t hdr_len = pkt->layers[i].hdr_len;
            if (ipv6_is_fragment(ip6_hdr, hdr_len))
            {
                return true;
            }
        }
    }

    return false;
}

bool packet_has_tcp(const struct packet *pkt)
{
    if (packet_get_innermost_layer(pkt, LAYER_TYPE_TCP))
    {
        return true;
    }
    else
    {
        return false;
    }
}

bool packet_has_udp(const struct packet *pkt)
{
    if (packet_get_innermost_layer(pkt, LAYER_TYPE_UDP))
    {
        return true;
    }
    else
    {
        return false;
    }
}

// foreach layer
uint8_t packet_get_layer_count(const struct packet *pkt)
{
    return pkt->layers_used;
}

enum layer_type packet_get_layer_type(const struct packet *pkt, uint8_t index)
{
    return pkt->layers[index].type;
}

const char *packet_get_layer_hdr_ptr(const struct packet *pkt, uint8_t index)
{
    return pkt->layers[index].hdr_ptr;
}

const char *packet_get_layer_pld_ptr(const struct packet *pkt, uint8_t index)
{
    return pkt->layers[index].pld_ptr;
}

uint16_t packet_get_layer_hdr_len(const struct packet *pkt, uint8_t index)
{
    return pkt->layers[index].hdr_len;
}

uint16_t packet_get_layer_pld_len(const struct packet *pkt, uint8_t index)
{
    return pkt->layers[index].pld_len;
}

// get tcp layer
const struct layer_record *packet_get0_tcp_layer(const struct packet *pkt)
{
    return packet_get_innermost_layer(pkt, LAYER_TYPE_TCP);
}

const char *packet_get_tcp_hdr_ptr(const struct packet *pkt)
{
    const struct layer_record *layer = packet_get0_tcp_layer(pkt);
    if (layer)
    {
        return layer->hdr_ptr;
    }
    else
    {
        return NULL;
    }
}

const char *packet_get_tcp_pld_ptr(const struct packet *pkt)
{
    const struct layer_record *layer = packet_get0_tcp_layer(pkt);
    if (layer)
    {
        return layer->pld_ptr;
    }
    else
    {
        return NULL;
    }
}

uint16_t packet_get_tcp_hdr_len(const struct packet *pkt)
{
    const struct layer_record *layer = packet_get0_tcp_layer(pkt);
    if (layer)
    {
        return layer->hdr_len;
    }
    else
    {
        return 0;
    }
}

uint16_t packet_get_tcp_pld_len(const struct packet *pkt)
{
    const struct layer_record *layer = packet_get0_tcp_layer(pkt);
    if (layer)
    {
        return layer->pld_len;
    }
    else
    {
        return 0;
    }
}

uint16_t packet_get_tcp_sport(const struct packet *pkt)
{
    const char *hdr_ptr = packet_get_tcp_hdr_ptr(pkt);
    if (hdr_ptr)
    {
        return tcp_hdr_get_sport((struct tcphdr *)hdr_ptr);
    }
    else
    {
        return 0;
    }
}

uint16_t packet_get_tcp_dport(const struct packet *pkt)
{
    const char *hdr_ptr = packet_get_tcp_hdr_ptr(pkt);
    if (hdr_ptr)
    {
        return tcp_hdr_get_dport((struct tcphdr *)hdr_ptr);
    }
    else
    {
        return 0;
    }
}

uint32_t packet_get_tcp_seq(const struct packet *pkt)
{
    const char *hdr_ptr = packet_get_tcp_hdr_ptr(pkt);
    if (hdr_ptr)
    {
        return tcp_hdr_get_seq((struct tcphdr *)hdr_ptr);
    }
    else
    {
        return 0;
    }
}

uint32_t packet_get_tcp_ack(const struct packet *pkt)
{
    const char *hdr_ptr = packet_get_tcp_hdr_ptr(pkt);
    if (hdr_ptr)
    {
        return tcp_hdr_get_ack((struct tcphdr *)hdr_ptr);
    }
    else
    {
        return 0;
    }
}

uint8_t packet_get_tcp_flags(const struct packet *pkt)
{
    const char *hdr_ptr = packet_get_tcp_hdr_ptr(pkt);
    if (hdr_ptr)
    {
        return tcp_hdr_get_flags((struct tcphdr *)hdr_ptr);
    }
    else
    {
        return 0;
    }
}

bool packet_has_tcp_flag_urg(const struct packet *pkt)
{
    if (packet_get_tcp_flags(pkt) & TH_URG)
    {
        return true;
    }
    else
    {
        return false;
    }
}

bool packet_has_tcp_flag_ack(const struct packet *pkt)
{
    if (packet_get_tcp_flags(pkt) & TH_ACK)
    {
        return true;
    }
    else
    {
        return false;
    }
}

bool packet_has_tcp_flag_psh(const struct packet *pkt)
{
    if (packet_get_tcp_flags(pkt) & TH_PUSH)
    {
        return true;
    }
    else
    {
        return false;
    }
}

bool packet_has_tcp_flag_rst(const struct packet *pkt)
{
    if (packet_get_tcp_flags(pkt) & TH_RST)
    {
        return true;
    }
    else
    {
        return false;
    }
}

bool packet_has_tcp_flag_syn(const struct packet *pkt)
{
    if (packet_get_tcp_flags(pkt) & TH_SYN)
    {
        return true;
    }
    else
    {
        return false;
    }
}

bool packet_has_tcp_flag_fin(const struct packet *pkt)
{
    if (packet_get_tcp_flags(pkt) & TH_FIN)
    {
        return true;
    }
    else
    {
        return false;
    }
}

// get inner udp layer
const struct layer_record *packet_get0_inner_udp_layer(const struct packet *pkt)
{
    return packet_get_innermost_layer(pkt, LAYER_TYPE_UDP);
}

const char *packet_get_inner_udp_hdr_ptr(const struct packet *pkt)
{
    const struct layer_record *layer = packet_get0_inner_udp_layer(pkt);
    if (layer)
    {
        return layer->hdr_ptr;
    }
    else
    {
        return NULL;
    }
}

const char *packet_get_inner_udp_pld_ptr(const struct packet *pkt)
{
    const struct layer_record *layer = packet_get0_inner_udp_layer(pkt);
    if (layer)
    {
        return layer->pld_ptr;
    }
    else
    {
        return NULL;
    }
}

uint16_t packet_get_inner_udp_hdr_len(const struct packet *pkt)
{
    const struct layer_record *layer = packet_get0_inner_udp_layer(pkt);
    if (layer)
    {
        return layer->hdr_len;
    }
    else
    {
        return 0;
    }
}

uint16_t packet_get_inner_udp_pld_len(const struct packet *pkt)
{
    const struct layer_record *layer = packet_get0_inner_udp_layer(pkt);
    if (layer)
    {
        return layer->pld_len;
    }
    else
    {
        return 0;
    }
}

uint16_t packet_get_inner_udp_sport(const struct packet *pkt)
{
    const char *hdr_ptr = packet_get_inner_udp_hdr_ptr(pkt);
    if (hdr_ptr)
    {
        return udp_hdr_get_sport((struct udphdr *)hdr_ptr);
    }
    else
    {
        return 0;
    }
}

uint16_t packet_get_inner_udp_dport(const struct packet *pkt)
{
    const char *hdr_ptr = packet_get_inner_udp_hdr_ptr(pkt);
    if (hdr_ptr)
    {
        return udp_hdr_get_dport((struct udphdr *)hdr_ptr);
    }
    else
    {
        return 0;
    }
}

// get outer udp layer
const struct layer_record *packet_get0_outer_udp_layer(const struct packet *pkt)
{
    return packet_get_outermost_layer(pkt, LAYER_TYPE_UDP);
}

const char *packet_get_outer_udp_hdr_ptr(const struct packet *pkt)
{
    const struct layer_record *layer = packet_get0_outer_udp_layer(pkt);
    if (layer)
    {
        return layer->hdr_ptr;
    }
    else
    {
        return NULL;
    }
}

const char *packet_get_outer_udp_pld_ptr(const struct packet *pkt)
{
    const struct layer_record *layer = packet_get0_outer_udp_layer(pkt);
    if (layer)
    {
        return layer->pld_ptr;
    }
    else
    {
        return NULL;
    }
}

uint16_t packet_get_outer_udp_hdr_len(const struct packet *pkt)
{
    const struct layer_record *layer = packet_get0_outer_udp_layer(pkt);
    if (layer)
    {
        return layer->hdr_len;
    }
    else
    {
        return 0;
    }
}

uint16_t packet_get_outer_udp_pld_len(const struct packet *pkt)
{
    const struct layer_record *layer = packet_get0_outer_udp_layer(pkt);
    if (layer)
    {
        return layer->pld_len;
    }
    else
    {
        return 0;
    }
}

uint16_t packet_get_outer_udp_sport(const struct packet *pkt)
{
    const char *hdr_ptr = packet_get_outer_udp_hdr_ptr(pkt);
    if (hdr_ptr)
    {
        return udp_hdr_get_sport((struct udphdr *)hdr_ptr);
    }
    else
    {
        return 0;
    }
}

uint16_t packet_get_outer_udp_dport(const struct packet *pkt)
{
    const char *hdr_ptr = packet_get_outer_udp_hdr_ptr(pkt);
    if (hdr_ptr)
    {
        return udp_hdr_get_dport((struct udphdr *)hdr_ptr);
    }
    else
    {
        return 0;
    }
}
