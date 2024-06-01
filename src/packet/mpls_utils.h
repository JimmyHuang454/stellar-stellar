#ifndef _MPLS_UTILS_H
#define _MPLS_UTILS_H

#ifdef __cplusplus
extern "C"
{
#endif

#include <stdio.h>
#include <string.h>
#include <arpa/inet.h>

#define MPLS_LABEL_MASK 0xFFFFF000
#define MPLS_EXP_MASK 0x00000E00
#define MPLS_STACK_MASK 0x00000100
#define MPLS_TTL_MASK 0x000000FF

#define MPLS_LABEL_SHIFT 12
#define MPLS_EXP_SHIFT 9
#define MPLS_STACK_SHIFT 8
#define MPLS_TTL_SHIFT 0

/* Reference: RFC 5462, RFC 3032
 *
 *  0                   1                   2                   3
 *  0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
 * +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 * |                Label                  | EXP |S|       TTL     |
 * +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 *
 *	Label:  Label Value, 20 bits
 *	EXP:    Experimental, 3 bits
 *	S:      Bottom of Stack, 1 bit
 *	TTL:    Time to Live, 8 bits
 */

struct mpls_hdr
{
    uint32_t entry;
};

/******************************************************************************
 * get
 ******************************************************************************/

static inline uint32_t mpls_hdr_get_label(const struct mpls_hdr *hdr)
{
    return ((ntohl(hdr->entry) & MPLS_LABEL_MASK) >> MPLS_LABEL_SHIFT);
}

static inline uint8_t mpls_hdr_get_exp(const struct mpls_hdr *hdr)
{
    return ((ntohl(hdr->entry) & MPLS_EXP_MASK) >> MPLS_EXP_SHIFT);
}

static inline uint8_t mpls_hdr_get_bos(const struct mpls_hdr *hdr)
{
    return ((ntohl(hdr->entry) & MPLS_STACK_MASK) >> MPLS_STACK_SHIFT);
}

static inline uint8_t mpls_hdr_get_ttl(const struct mpls_hdr *hdr)
{
    return ((ntohl(hdr->entry) & MPLS_TTL_MASK) >> MPLS_TTL_SHIFT);
}

/******************************************************************************
 * set
 ******************************************************************************/

static inline void mpls_hdr_set_label(struct mpls_hdr *hdr, uint32_t label)
{
    hdr->entry = htonl((ntohl(hdr->entry) & ~MPLS_LABEL_MASK) | (label << MPLS_LABEL_SHIFT));
}

static inline void mpls_hdr_set_exp(struct mpls_hdr *hdr, uint8_t exp)
{
    hdr->entry = htonl((ntohl(hdr->entry) & ~MPLS_EXP_MASK) | (exp << MPLS_EXP_SHIFT));
}

static inline void mpls_hdr_set_bos(struct mpls_hdr *hdr, uint8_t bos)
{
    hdr->entry = htonl((ntohl(hdr->entry) & ~MPLS_STACK_MASK) | (bos << MPLS_STACK_SHIFT));
}

static inline void mpls_hdr_set_ttl(struct mpls_hdr *hdr, uint8_t ttl)
{
    hdr->entry = htonl((ntohl(hdr->entry) & ~MPLS_TTL_MASK) | (ttl << MPLS_TTL_SHIFT));
}

/******************************************************************************
 * print
 ******************************************************************************/

static inline int mpls_hdr_to_str(const struct mpls_hdr *hdr, char *buf, size_t size)
{
    return snprintf(buf, size, "MPLS: label=%u exp=%u bos=%u ttl=%u",
                    mpls_hdr_get_label(hdr), mpls_hdr_get_exp(hdr),
                    mpls_hdr_get_bos(hdr), mpls_hdr_get_ttl(hdr));
}

#ifdef __cplusplus
}
#endif

#endif
