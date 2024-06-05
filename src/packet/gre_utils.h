#ifndef _GRE_UTILS_H
#define _GRE_UTILS_H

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

/*
 * Enhanced GRE header (Version 1)
 *
 *   0                   1                   2                   3
 *   0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
 *  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 *  |C|R|K|S|s|Recur|A| Flags | Ver |         Protocol Type         |
 *  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 *  |    Key (HW) Payload Length    |       Key (LW) Call ID        |
 *  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 *  |                  Sequence Number (Optional)                   |
 *  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 *  |               Acknowledgment Number (Optional)                |
 *  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 *
 * https://datatracker.ietf.org/doc/html/rfc2637
 */

struct gre_hdr
{
    uint16_t flags_ver;
    uint16_t protocol;
};

struct sre
{
    uint16_t address_family;
    uint8_t sre_offset;
    uint8_t sre_length;
};

#define GRE_CHECKSUM 0x8000
#define GRE_ROUTING 0x4000
#define GRE_KEY 0x2000
#define GRE_SEQUENCE 0x1000
#define GRE_STRICTSOURCE 0x0800
#define GRE_RECURSION 0x0700
#define GRE_ACK 0x0080          /* only in special PPTPized GRE header */
#define GRE_RESERVED_PPP 0x0078 /* only in special PPTPized GRE header */
#define GRE_RESERVED 0x00F8

/******************************************************************************
 * get
 ******************************************************************************/

static inline uint8_t gre_hdr_get_ver(const struct gre_hdr *hdr)
{
    return ntohs(hdr->flags_ver) & 0x07;
}

// ethernet protocol type
static inline uint16_t gre_hdr_get_proto(const struct gre_hdr *hdr)
{
    return ntohs(hdr->protocol);
}

static inline uint16_t calc_grev0_hdr_len(const char *data, uint32_t len)
{
    const struct gre_hdr *hdr = (const struct gre_hdr *)data;
    uint16_t hdr_len = 4;
    uint16_t flags = ntohs(hdr->flags_ver);
    if ((flags & GRE_CHECKSUM) || (flags & GRE_ROUTING))
    {
        hdr_len += 4; // skip checksum and offset fields
    }
    if (flags & GRE_KEY)
    {
        hdr_len += 4; // skip key field
    }
    if (flags & GRE_SEQUENCE)
    {
        hdr_len += 4; // skip sequence number field
    }
    if (flags & GRE_ROUTING)
    {
        while (hdr_len + sizeof(struct sre) <= len)
        {
            struct sre *sre = (struct sre *)((char *)data + hdr_len);
            if (sre->sre_length == 0)
            {
                hdr_len += sizeof(struct sre);
                break;
            }
            else
            {
                hdr_len += sizeof(struct sre) + sre->sre_length;
            }
        }
    }
    return hdr_len;
}

static inline uint16_t calc_grev1_hdr_len(const char *data, uint32_t len)
{
    const struct gre_hdr *hdr = (const struct gre_hdr *)data;
    uint16_t hdr_len = 8;
    uint16_t flags = ntohs(hdr->flags_ver);
    if (flags & GRE_SEQUENCE)
    {
        hdr_len += 4;
    }
    if (flags & GRE_ACK)
    {
        hdr_len += 4;
    }
    return hdr_len;
}

static inline uint16_t calc_gre_hdr_len(const char *data, uint32_t len)
{
    const struct gre_hdr *hdr = (const struct gre_hdr *)data;
    switch (gre_hdr_get_ver(hdr))
    {
    case 0:
        return calc_grev0_hdr_len(data, len);
    case 1:
        return calc_grev1_hdr_len(data, len);
    default:
        return 0;
    }
}

/******************************************************************************
 * set
 ******************************************************************************/

// TODO

/******************************************************************************
 * print
 ******************************************************************************/

static inline int gre_hdr_to_str(const struct gre_hdr *hdr, char *buf, size_t size)
{
    memset(buf, 0, size);
    uint16_t proto = gre_hdr_get_proto(hdr);
    return snprintf(buf, size, "GRE: version=%u proto=%s",
                    gre_hdr_get_ver(hdr), eth_proto_to_str(proto));
}

#ifdef __cplusplus
}
#endif

#endif
