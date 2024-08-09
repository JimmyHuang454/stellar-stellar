#pragma once

#ifdef __cplusplus
extern "C"
{
#endif

#include <stdio.h>
#include <string.h>
#include <arpa/inet.h>

/*
 * https://en.wikipedia.org/wiki/GPRS_Tunnelling_Protocol
 *
 *  GTP-C: Gateway GPRS Support Nodes (GGSN) <----> Serving GPRS support Nodes (SGSN)
 *  GTP-U: Radio Access Network <----> Core Network
 *
 * GTPv1:
 *  -> GTPv1-C
 *  -> GTPv1-U
 */

/*
 * GTP version 1
 *
 *   0                   1                   2                   3
 *   0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
 *  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 *  | Ver |T|R|E|S|N|  Message Type |       Message Length          |
 *  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 *  |                             TEID                              |
 *  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 *  |        Sequence Number(O)     |N-PDU Number(O)|Next Ext Hdr(O)| (optional headers)
 *  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 *
 * Message Length:
 *      a 16-bit field that indicates the length of the payload in bytes
 *      (rest of the packet following the mandatory 8-byte GTP header).
 *      Includes the optional fields.
 */

/*
 * Next Extension Headers
 *
 *   0                   1                   2                   3
 *   0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
 *  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 *  | Length        |                Contents                       |
 *  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 *  |                         ...                                   |
 *  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 *  |           Contents                            | Next Ext Hdr  |
 *  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 *
 * Extension length
 *      an 8-bit field. This field states the length of this extension header,
 *      including the length, the contents, and the next extension header field,
 *      in 4-octet units, so the length of the extension must always be a multiple of 4.
 */

struct gtp1_hdr
{
    uint8_t flags;
    uint8_t msg_type;
    uint16_t msg_len;
    uint32_t teid;
} __attribute__((packed));

struct gtp1_hdr_long
{
    uint8_t flags;
    uint8_t msg_type;
    uint16_t msg_len;
    uint32_t teid;

    uint16_t seq;
    uint8_t npdu;
    uint8_t next_ext_hdr;
} __attribute__((packed));

#define GTP1_FLAG_N_PDU (0x01)
#define GTP1_FLAG_SEQ_NUM (0x02)
#define GTP1_FLAG_EXT_HDR (0x04)
#define GTP1_FLAG_RESERVED (0x08)
#define GTP1_FLAG_PROTOCOL (0x10)
#define GTP1_FLAG_VERSION (0xE0)

/******************************************************************************
 * get
 ******************************************************************************/

static inline uint8_t gtp1_hdr_get_flags(const struct gtp1_hdr *gtp)
{
    return gtp->flags;
}

static inline uint8_t gtp1_hdr_get_version(const struct gtp1_hdr *gtp)
{
    return (gtp->flags & GTP1_FLAG_VERSION) >> 5;
}

static inline uint8_t gtp1_hdr_get_proto(const struct gtp1_hdr *gtp)
{
    return (gtp->flags & GTP1_FLAG_PROTOCOL) >> 4;
}

static inline uint8_t gtp1_hdr_get_reserved(const struct gtp1_hdr *gtp)
{
    return (gtp->flags & GTP1_FLAG_RESERVED) >> 3;
}

static inline uint8_t gtp1_hdr_get_ext_flag(const struct gtp1_hdr *gtp)
{
    return (gtp->flags & GTP1_FLAG_EXT_HDR) >> 2;
}

static inline uint8_t gtp1_hdr_get_seq_flag(const struct gtp1_hdr *gtp)
{
    return (gtp->flags & GTP1_FLAG_SEQ_NUM) >> 1;
}

static inline uint8_t gtp1_hdr_get_npdu_flag(const struct gtp1_hdr *gtp)
{
    return (gtp->flags & GTP1_FLAG_N_PDU) >> 0;
}

static inline uint8_t gtp1_hdr_get_msg_type(const struct gtp1_hdr *gtp)
{
    return gtp->msg_type;
}

static inline uint16_t gtp1_hdr_get_msg_len(const struct gtp1_hdr *gtp)
{
    return ntohs(gtp->msg_len);
}

static inline uint32_t gtp1_hdr_get_teid(const struct gtp1_hdr *gtp)
{
    return ntohl(gtp->teid);
}

static inline uint16_t gtp1_hdr_get_seq(const struct gtp1_hdr *gtp)
{
    if (gtp1_hdr_get_seq_flag(gtp))
    {
        const struct gtp1_hdr_long *gtp_long = (const struct gtp1_hdr_long *)gtp;
        return ntohs(gtp_long->seq);
    }
    else
    {
        return 0;
    }
}

static inline uint8_t gtp1_hdr_get_npdu(const struct gtp1_hdr *gtp)
{
    if (gtp1_hdr_get_npdu_flag(gtp))
    {
        const struct gtp1_hdr_long *gtp_long = (const struct gtp1_hdr_long *)gtp;
        return gtp_long->npdu;
    }
    else
    {
        return 0;
    }
}

static inline uint8_t gtp1_hdr_get_next_ext_type(const struct gtp1_hdr *gtp)
{
    if (gtp1_hdr_get_ext_flag(gtp))
    {
        const struct gtp1_hdr_long *gtp_long = (const struct gtp1_hdr_long *)gtp;
        return gtp_long->next_ext_hdr;
    }
    else
    {
        return 0;
    }
}

// include gtp fixed header and optional headers and extension headers
static inline uint16_t calc_gtp1_hdr_len(const char *data, uint16_t len)
{
    if (data == NULL || len < sizeof(struct gtp1_hdr))
    {
        return 0;
    }

    const struct gtp1_hdr *gtp = (const struct gtp1_hdr *)data;
    if (gtp1_hdr_get_version(gtp) != 1)
    {
        return 0;
    }

    if (gtp1_hdr_get_flags(gtp) & (GTP1_FLAG_SEQ_NUM | GTP1_FLAG_N_PDU | GTP1_FLAG_EXT_HDR))
    {
        if (sizeof(struct gtp1_hdr_long) > len)
        {
            return 0;
        }

        const struct gtp1_hdr_long *gtp_long = (const struct gtp1_hdr_long *)data;
        uint8_t next_ext_hdr = gtp_long->next_ext_hdr;
        uint16_t offset = sizeof(struct gtp1_hdr_long);

        if (gtp1_hdr_get_flags(gtp) & GTP1_FLAG_EXT_HDR)
        {
            while (next_ext_hdr)
            {
                if (offset + 1 > len)
                {
                    return 0;
                }
                uint8_t ext_hdr_len = *((char *)data + offset) * 4 - 2;
                if (offset + ext_hdr_len > len)
                {
                    return 0;
                }
                offset += ext_hdr_len + 1; // skip extension header
                next_ext_hdr = *((char *)data + offset);
            }
            offset+=1; //next_ext_hdr==0 occupy 1 byte
        }
        return offset; 
    }
    else
    {
        return sizeof(struct gtp1_hdr);
    }
}

/******************************************************************************
 * set
 ******************************************************************************/

static inline void gtp1_hdr_set_flags(struct gtp1_hdr *gtp, uint8_t flags)
{
    gtp->flags = flags;
}

static inline void gtp1_hdr_set_version(struct gtp1_hdr *gtp, uint8_t version)
{
    gtp->flags = (gtp->flags & ~GTP1_FLAG_VERSION) | (version << 5);
}

static inline void gtp1_hdr_set_proto(struct gtp1_hdr *gtp, uint8_t protocol_type)
{
    gtp->flags = (gtp->flags & ~GTP1_FLAG_PROTOCOL) | (protocol_type << 4);
}

static inline void gtp1_hdr_set_reserved(struct gtp1_hdr *gtp, uint8_t reserved)
{
    gtp->flags = (gtp->flags & ~GTP1_FLAG_RESERVED) | (reserved << 3);
}

static inline void gtp1_hdr_set_ext_flag(struct gtp1_hdr *gtp, uint8_t ext_flag)
{
    gtp->flags = (gtp->flags & ~GTP1_FLAG_EXT_HDR) | (ext_flag << 2);
}

static inline void gtp1_hdr_set_seq_flag(struct gtp1_hdr *gtp, uint8_t seq_flag)
{
    gtp->flags = (gtp->flags & ~GTP1_FLAG_SEQ_NUM) | (seq_flag << 1);
}

static inline void gtp1_hdr_set_npdu_flag(struct gtp1_hdr *gtp, uint8_t npdu_flag)
{
    gtp->flags = (gtp->flags & ~GTP1_FLAG_N_PDU) | (npdu_flag << 0);
}

static inline void gtp1_hdr_set_msg_type(struct gtp1_hdr *gtp, uint8_t msg_type)
{
    gtp->msg_type = msg_type;
}

static inline void gtp1_hdr_set_msg_len(struct gtp1_hdr *gtp, uint16_t msg_len)
{
    gtp->msg_len = htons(msg_len);
}

static inline void gtp1_hdr_set_teid(struct gtp1_hdr *gtp, uint32_t teid)
{
    gtp->teid = htonl(teid);
}

static inline void gtp1_hdr_set_seq(struct gtp1_hdr *gtp, uint16_t seq)
{
    if (gtp1_hdr_get_seq_flag(gtp))
    {
        struct gtp1_hdr_long *gtp_long = (struct gtp1_hdr_long *)gtp;
        gtp_long->seq = htons(seq);
    }
}

static inline void gtp1_hdr_set_npdu(struct gtp1_hdr *gtp, uint8_t npdu)
{
    if (gtp1_hdr_get_npdu_flag(gtp))
    {
        struct gtp1_hdr_long *gtp_long = (struct gtp1_hdr_long *)gtp;
        gtp_long->npdu = npdu;
    }
}

static inline void gtp1_hdr_set_next_ext_type(struct gtp1_hdr *gtp, uint8_t next_ext_hdr)
{
    if (gtp1_hdr_get_ext_flag(gtp))
    {
        struct gtp1_hdr_long *gtp_long = (struct gtp1_hdr_long *)gtp;
        gtp_long->next_ext_hdr = next_ext_hdr;
    }
}

/******************************************************************************
 * print
 ******************************************************************************/

static inline int gtp1_hdr_to_str(const struct gtp1_hdr *gtp, char *buf, size_t len)
{
    memset(buf, 0, len);

    int used = 0;
    used += snprintf(buf + used, len - used, "GTP: flags=0x%02x (version=%u, protocol=%u, reserved=%u, ext_flag=%u, seq_flag=%u, npdu_flag=%u), msg_type=0x%02x, msg_len=%u, teid=%u",
                     gtp1_hdr_get_flags(gtp),
                     gtp1_hdr_get_version(gtp),
                     gtp1_hdr_get_proto(gtp),
                     gtp1_hdr_get_reserved(gtp),
                     gtp1_hdr_get_ext_flag(gtp),
                     gtp1_hdr_get_seq_flag(gtp),
                     gtp1_hdr_get_npdu_flag(gtp),
                     gtp1_hdr_get_msg_type(gtp),
                     gtp1_hdr_get_msg_len(gtp),
                     gtp1_hdr_get_teid(gtp));

    if (gtp1_hdr_get_seq_flag(gtp))
    {
        used += snprintf(buf + used, len - used, ", seq=%u", gtp1_hdr_get_seq(gtp));
    }
    if (gtp1_hdr_get_npdu_flag(gtp))
    {
        used += snprintf(buf + used, len - used, ", npdu=%u", gtp1_hdr_get_npdu(gtp));
    }
    if (gtp1_hdr_get_ext_flag(gtp))
    {
        used += snprintf(buf + used, len - used, ", next_ext_hdr=%u", gtp1_hdr_get_next_ext_type(gtp));
    }
    return used;
}

#ifdef __cplusplus
}
#endif
