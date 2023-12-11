#include <string.h>
#include <stdio.h>

#include "session_address.h"

void session_address_init(struct session_address *addr, const struct packet *packet)
{
    memset(addr, 0, sizeof(struct session_address));
    // TODO
}

void session_address_tostring(const struct session_address *addr, char *buf, size_t len)
{
    char *ptr = buf;
    size_t used = 0;
    size_t tlen = 0;
    for (int i = 0; i < addr->used; i++)
    {
        const struct layer_tuple *tuple = &addr->layers[i];
        switch (tuple->type)
        {
        case LAYER_IPV4:
            if (len - used < 32)
            {
                return;
            }
            inet_ntop(AF_INET, &tuple->tuple.ipv4.src, ptr, len - used);
            tlen = strlen(ptr);
            used += tlen;
            ptr += tlen;
            *ptr++ = '-';
            used += 1;

            inet_ntop(AF_INET, &tuple->tuple.ipv4.dst, ptr, len - used);
            tlen = strlen(ptr);
            used += tlen;
            ptr += tlen;
            *ptr++ = '/';
            used += 1;
            break;
        case LAYER_IPV6:
            if (len - used < 64)
            {
                return;
            }
            inet_ntop(AF_INET6, &tuple->tuple.ipv6.src, ptr, len - used);
            tlen = strlen(ptr);
            used += tlen;
            ptr += tlen;
            *ptr++ = '-';
            used += 1;

            inet_ntop(AF_INET6, &tuple->tuple.ipv6.dst, ptr, len - used);
            tlen = strlen(ptr);
            used += tlen;
            ptr += tlen;
            *ptr++ = '/';
            used += 1;
            break;
        case LAYER_TCP:
            if (len - used < 16)
            {
                return;
            }
            snprintf(ptr, len - used, "%u-%u", ntohs(tuple->tuple.tcp.src), ntohs(tuple->tuple.tcp.dst));
            tlen = strlen(ptr);
            used += tlen;
            ptr += tlen;
            *ptr++ = '/';
            used += 1;
            break;
        case LAYER_UDP:
            if (len - used < 16)
            {
                return;
            }
            snprintf(ptr, len - used, "%u-%u", ntohs(tuple->tuple.udp.src), ntohs(tuple->tuple.udp.dst));
            tlen = strlen(ptr);
            used += tlen;
            ptr += tlen;
            *ptr++ = '/';
            used += 1;
            break;
        default:
            return;
        }
    }
}

void session_address_reverse(struct session_address *addr)
{
    for (int i = 0; i < addr->used; i++)
    {
        struct layer_tuple *tuple = &addr->layers[i];
        switch (tuple->type)
        {
        case LAYER_IPV4:
        {
            struct in_addr tmp = tuple->tuple.ipv4.src;
            tuple->tuple.ipv4.src = tuple->tuple.ipv4.dst;
            tuple->tuple.ipv4.dst = tmp;
            break;
        }
        case LAYER_IPV6:
        {
            struct in6_addr tmp = tuple->tuple.ipv6.src;
            tuple->tuple.ipv6.src = tuple->tuple.ipv6.dst;
            tuple->tuple.ipv6.dst = tmp;
            break;
        }
        case LAYER_TCP:
        {
            uint16_t tmp = tuple->tuple.tcp.src;
            tuple->tuple.tcp.src = tuple->tuple.tcp.dst;
            tuple->tuple.tcp.dst = tmp;
            break;
        }
        case LAYER_UDP:
        {
            uint16_t tmp = tuple->tuple.udp.src;
            tuple->tuple.udp.src = tuple->tuple.udp.dst;
            tuple->tuple.udp.dst = tmp;
            break;
        }
        default:
            return;
        }
    }
}

// cmp src and dst
// return: src - dst
int session_address_selfcmp(struct session_address *addr)
{
    int ret = 0;
    for (int i = 0; i < addr->used; i++)
    {
        struct layer_tuple *tuple = &addr->layers[i];
        switch (tuple->type)
        {
        case LAYER_IPV4:
        {
            ret = tuple->tuple.ipv4.src.s_addr - tuple->tuple.ipv4.dst.s_addr;
            if (ret != 0)
            {
                return ret;
            }
            break;
        }
        case LAYER_IPV6:
        {
            for (int j = 0; j < 16; j++)
            {
                ret = tuple->tuple.ipv6.src.s6_addr[j] - tuple->tuple.ipv6.dst.s6_addr[j];
                if (ret != 0)
                {
                    return ret;
                }
            }
            break;
        }
        case LAYER_TCP:
        {
            ret = tuple->tuple.tcp.src - tuple->tuple.tcp.dst;
            if (ret != 0)
            {
                return ret;
            }
            break;
        }
        case LAYER_UDP:
        {
            ret = tuple->tuple.udp.src - tuple->tuple.udp.dst;
            if (ret != 0)
            {
                return ret;
            }
            break;
        }
        default:
            break;
        }
    }
    return 0;
}
