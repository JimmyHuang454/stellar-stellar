#ifndef _VXLAN_UTILS_H
#define _VXLAN_UTILS_H

#ifdef __cplusplus
extern "C"
{
#endif

#include <stdio.h>
#include <string.h>
#include <arpa/inet.h>

/*
 * VXLAN Header
 *
 *   0                   1                   2                   3
 *   0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
 *  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 *  |R|R|R|R|I|R|R|R|            Reserved                           |
 *  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 *  |                VXLAN Network Identifier (VNI) |   Reserved    |
 *  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 */

struct vxlan_hdr
{
    uint32_t vxlan_flags;
    uint32_t vxlan_vni;
};

/******************************************************************************
 * get
 ******************************************************************************/

static inline uint8_t vxlan_hdr_get_flags(const struct vxlan_hdr *hdr)
{
    return (ntohl(hdr->vxlan_flags) & 0xff000000) >> 24;
}

static inline uint32_t vxlan_hdr_get_vni(const struct vxlan_hdr *hdr)
{
    return (ntohl(hdr->vxlan_vni) & 0xffffff00) >> 8;
}

/******************************************************************************
 * set
 ******************************************************************************/

static inline void vxlan_hdr_set_flags(struct vxlan_hdr *hdr, uint8_t flags)
{
    hdr->vxlan_flags = htonl((ntohl(hdr->vxlan_flags) & ~0xff000000) | (flags << 24));
}

static inline void vxlan_hdr_set_vni(struct vxlan_hdr *hdr, uint32_t vni)
{
    hdr->vxlan_vni = htonl((ntohl(hdr->vxlan_vni) & ~0xffffff00) | (vni << 8));
}

/******************************************************************************
 * print
 ******************************************************************************/

static inline int vxlan_hdr_to_str(const struct vxlan_hdr *hdr, char *buf, size_t size)
{
    memset(buf, 0, size);
    return snprintf(buf, size, "VXLAN: flags=%u vni=%u",
                    vxlan_hdr_get_flags(hdr), vxlan_hdr_get_vni(hdr));
}

#ifdef __cplusplus
}
#endif

#endif
