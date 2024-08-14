#pragma once

#ifdef __cplusplus
extern "C"
{
#endif

#include <stdio.h>
#include <string.h>
#include <arpa/inet.h>
#include "eth_utils.h"

/*
 * GRE Header Format (Version 0)
 *
 *   0                   1                   2                   3
 *   0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
 *  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 *  |C|R|K|S|s|Recur|  Flags  | Ver |         Protocol Type         |
 *  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 *  |      Checksum (optional)      |       Offset (optional)       |
 *  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 *  |                         Key (optional)                        |
 *  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 *  |                    Sequence Number (optional)                 |
 *  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 *  |                         Routing (optional)
 *  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 *
 *   0                   1                   2                   3
 *   0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
 *  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 *  |       Address Family          |  SRE Offset   |  SRE Length   |
 *  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 *  |                        Routing Information ...
 *  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 *
 * https://datatracker.ietf.org/doc/html/rfc1701
 * https://datatracker.ietf.org/doc/html/rfc2890
 */

struct gre0_hdr
{
    uint16_t flags;
    uint16_t protocol;
};

struct sre
{
    uint16_t family;
    uint8_t offset;
    uint8_t length;
};

#define GRE0_FLAG_CHECKSUM 0x8000
#define GRE0_FLAG_ROUTING 0x4000
#define GRE0_FLAG_KEY 0x2000
#define GRE0_FLAG_SEQUENCE 0x1000
#define GRE0_FLAG_STRICT 0x0800
#define GRE0_FLAG_RECURSION 0x0700
#define GRE0_FLAG_VERSION 0x0007

/******************************************************************************
 * get
 ******************************************************************************/

static inline uint16_t gre0_hdr_get_flags(const struct gre0_hdr *hdr)
{
    return ntohs(hdr->flags);
}

static inline uint8_t gre0_hdr_get_checksum_flag(const struct gre0_hdr *hdr)
{
    return (ntohs(hdr->flags) & GRE0_FLAG_CHECKSUM) >> 15;
}

static inline uint8_t gre0_hdr_get_routing_flag(const struct gre0_hdr *hdr)
{
    return (ntohs(hdr->flags) & GRE0_FLAG_ROUTING) >> 14;
}

static inline uint8_t gre0_hdr_get_key_flag(const struct gre0_hdr *hdr)
{
    return (ntohs(hdr->flags) & GRE0_FLAG_KEY) >> 13;
}

static inline uint8_t gre0_hdr_get_seq_flag(const struct gre0_hdr *hdr)
{
    return (ntohs(hdr->flags) & GRE0_FLAG_SEQUENCE) >> 12;
}

static inline uint8_t gre0_hdr_get_strict_flag(const struct gre0_hdr *hdr)
{
    return (ntohs(hdr->flags) & GRE0_FLAG_STRICT) >> 11;
}

static inline uint8_t gre0_hdr_get_version(const struct gre0_hdr *hdr)
{
    return ntohs(hdr->flags) & GRE0_FLAG_VERSION;
}

// ethernet protocol
static inline uint16_t gre0_hdr_get_proto(const struct gre0_hdr *hdr)
{
    return ntohs(hdr->protocol);
}

static inline uint16_t gre0_hdr_get_checksum(const struct gre0_hdr *hdr)
{
    if (gre0_hdr_get_checksum_flag(hdr))
    {
        const char *ptr = ((const char *)hdr) + 4;
        return ntohs(*(uint16_t *)ptr);
    }
    else
    {
        return 0;
    }
}

static inline uint16_t gre0_hdr_get_offset(const struct gre0_hdr *hdr)
{
    if (gre0_hdr_get_checksum_flag(hdr))
    {
        const char *ptr = ((const char *)hdr) + 6;
        return ntohs(*(uint16_t *)ptr);
    }
    else
    {
        return 0;
    }
}

static inline uint32_t gre0_hdr_get_key(const struct gre0_hdr *hdr)
{
    if (gre0_hdr_get_key_flag(hdr))
    {
        const char *ptr = ((const char *)hdr) + 4;
        if (gre0_hdr_get_checksum_flag(hdr))
        {
            ptr += 4;
        }

        return ntohl(*(uint32_t *)ptr);
    }
    else
    {
        return 0;
    }
}

static inline uint32_t gre0_hdr_get_seq(const struct gre0_hdr *hdr)
{
    if (gre0_hdr_get_seq_flag(hdr))
    {
        const char *ptr = ((const char *)hdr) + 4;
        if (gre0_hdr_get_checksum_flag(hdr))
        {
            ptr += 4;
        }

        if (gre0_hdr_get_key_flag(hdr))
        {
            ptr += 4;
        }

        return ntohl(*(uint32_t *)ptr);
    }
    else
    {
        return 0;
    }
}

static inline const char *gre0_hdr_get_routing_data(const struct gre0_hdr *hdr)
{
    if (gre0_hdr_get_routing_flag(hdr))
    {
        const char *ptr = ((const char *)hdr) + 4;
        if (gre0_hdr_get_checksum_flag(hdr))
        {
            ptr += 4;
        }

        if (gre0_hdr_get_key_flag(hdr))
        {
            ptr += 4;
        }

        if (gre0_hdr_get_seq_flag(hdr))
        {
            ptr += 4;
        }

        return ptr;
    }
    else
    {
        return NULL;
    }
}

static inline uint16_t gre0_hdr_get_routing_len(const struct gre0_hdr *hdr)
{
    if (gre0_hdr_get_routing_flag(hdr))
    {
        const char *ptr = gre0_hdr_get_routing_data(hdr);

        uint16_t hdr_len = 0;
        while (1)
        {
            struct sre *sre = (struct sre *)(ptr + hdr_len);
            if (sre->length == 0)
            {
                hdr_len += sizeof(struct sre);
                break;
            }
            else
            {
                hdr_len += sizeof(struct sre) + sre->length;
            }
        }
        return hdr_len;
    }
    else
    {
        return 0;
    }
}

static inline uint16_t calc_gre0_hdr_len(const char *data, uint32_t len)
{
    if (data == NULL || len < sizeof(struct gre0_hdr))
    {
        return 0;
    }
    const struct gre0_hdr *hdr = (const struct gre0_hdr *)data;
    uint16_t hdr_len = 4;
    uint16_t flags = ntohs(hdr->flags);
    if ((flags & GRE0_FLAG_CHECKSUM) || (flags & GRE0_FLAG_ROUTING))
    {
        hdr_len += 4; // skip checksum and offset fields
    }
    if (flags & GRE0_FLAG_KEY)
    {
        hdr_len += 4; // skip key field
    }
    if (flags & GRE0_FLAG_SEQUENCE)
    {
        hdr_len += 4; // skip sequence number field
    }
    if (flags & GRE0_FLAG_ROUTING)
    {
        while (hdr_len + sizeof(struct sre) <= len)
        {
            struct sre *sre = (struct sre *)((char *)data + hdr_len);
            if (sre->length == 0)
            {
                hdr_len += sizeof(struct sre);
                break;
            }
            else
            {
                hdr_len += sizeof(struct sre) + sre->length;
            }
        }
    }
    return hdr_len;
}

/******************************************************************************
 * set
 ******************************************************************************/

static inline void gre0_hdr_set_flags(struct gre0_hdr *hdr, uint16_t flags)
{
    hdr->flags = htons(flags);
}

static inline void gre0_hdr_set_checksum_flag(struct gre0_hdr *hdr, uint8_t flag)
{
    hdr->flags = htons((ntohs(hdr->flags) & ~GRE0_FLAG_CHECKSUM) | flag << 15);
}

static inline void gre0_hdr_set_routing_flag(struct gre0_hdr *hdr, uint8_t flag)
{
    hdr->flags = htons((ntohs(hdr->flags) & ~GRE0_FLAG_ROUTING) | flag << 14);
}

static inline void gre0_hdr_set_key_flag(struct gre0_hdr *hdr, uint8_t flag)
{
    hdr->flags = htons((ntohs(hdr->flags) & ~GRE0_FLAG_KEY) | flag << 13);
}

static inline void gre0_hdr_set_seq_flag(struct gre0_hdr *hdr, uint8_t flag)
{
    hdr->flags = htons((ntohs(hdr->flags) & ~GRE0_FLAG_SEQUENCE) | flag << 12);
}

static inline void gre0_hdr_set_strict_flag(struct gre0_hdr *hdr, uint8_t flag)
{
    hdr->flags = htons((ntohs(hdr->flags) & ~GRE0_FLAG_STRICT) | flag << 11);
}

static inline void gre0_hdr_set_version(struct gre0_hdr *hdr, uint8_t version)
{
    hdr->flags = htons((ntohs(hdr->flags) & ~GRE0_FLAG_VERSION) | version);
}

static inline void gre0_hdr_set_proto(struct gre0_hdr *hdr, uint16_t proto)
{
    hdr->protocol = htons(proto);
}

static inline void gre0_hdr_set_checksum(struct gre0_hdr *hdr, uint16_t checksum)
{
    if (gre0_hdr_get_checksum_flag(hdr))
    {
        char *ptr = ((char *)hdr) + 4;
        *(uint16_t *)ptr = htons(checksum);
    }
}

static inline void gre0_hdr_set_offset(struct gre0_hdr *hdr, uint16_t offset)
{
    if (gre0_hdr_get_checksum_flag(hdr))
    {
        char *ptr = ((char *)hdr) + 6;
        *(uint16_t *)ptr = htons(offset);
    }
}

static inline void gre0_hdr_set_key(struct gre0_hdr *hdr, uint32_t key)
{
    if (gre0_hdr_get_key_flag(hdr))
    {
        char *ptr = ((char *)hdr) + 4;
        if (gre0_hdr_get_checksum_flag(hdr))
        {
            ptr += 4;
        }

        *(uint32_t *)ptr = htonl(key);
    }
}

static inline void gre0_hdr_set_seq(struct gre0_hdr *hdr, uint32_t sequence)
{
    if (gre0_hdr_get_seq_flag(hdr))
    {
        char *ptr = ((char *)hdr) + 4;
        if (gre0_hdr_get_checksum_flag(hdr))
        {
            ptr += 4;
        }

        if (gre0_hdr_get_key_flag(hdr))
        {
            ptr += 4;
        }

        *(uint32_t *)ptr = htonl(sequence);
    }
}

static inline void gre0_hdr_set_routing_data(struct gre0_hdr *hdr, const char *data, uint16_t len)
{
    if (gre0_hdr_get_routing_flag(hdr))
    {
        char *ptr = ((char *)hdr) + 4;
        if (gre0_hdr_get_checksum_flag(hdr))
        {
            ptr += 4;
        }

        if (gre0_hdr_get_key_flag(hdr))
        {
            ptr += 4;
        }

        if (gre0_hdr_get_seq_flag(hdr))
        {
            ptr += 4;
        }

        memcpy(ptr, data, len);
    }
}

/******************************************************************************
 * print
 ******************************************************************************/

static inline int gre0_hdr_to_str(const struct gre0_hdr *hdr, char *buf, size_t size)
{
    memset(buf, 0, size);

    int used = 0;
    uint16_t proto = gre0_hdr_get_proto(hdr);
    used += snprintf(buf + used, size - used, "GRE: flags=0x%04x (checksum_flag=%u, routing_flag=%u, key_flag=%u, seq_flag=%u, strict_flag=%u, version=%u), proto=%s",
                     gre0_hdr_get_flags(hdr), gre0_hdr_get_checksum_flag(hdr), gre0_hdr_get_routing_flag(hdr), gre0_hdr_get_key_flag(hdr),
                     gre0_hdr_get_seq_flag(hdr), gre0_hdr_get_strict_flag(hdr), gre0_hdr_get_version(hdr), eth_proto_to_str(proto));
    if (gre0_hdr_get_checksum_flag(hdr))
    {
        used += snprintf(buf + used, size - used, ", checksum=0x%x, offset=%u", gre0_hdr_get_checksum(hdr), gre0_hdr_get_offset(hdr));
    }
    if (gre0_hdr_get_key_flag(hdr))
    {
        used += snprintf(buf + used, size - used, ", key=%u", gre0_hdr_get_key(hdr));
    }
    if (gre0_hdr_get_seq_flag(hdr))
    {
        used += snprintf(buf + used, size - used, ", seq=%u", gre0_hdr_get_seq(hdr));
    }
    if (gre0_hdr_get_routing_flag(hdr))
    {
        used += snprintf(buf + used, size - used, ", routing_len=%u", gre0_hdr_get_routing_len(hdr));
    }

    return used;
}

#ifdef __cplusplus
}
#endif
