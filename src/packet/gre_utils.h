#pragma once

#ifdef __cplusplus
extern "C"
{
#endif

#include "gre0_utils.h"
#include "gre1_utils.h"

#ifndef MIN
#define MIN(x, y) ((x) < (y) ? (x) : (y))
#endif

// return GRE version 0 or 1
// return 255 if not GRE
static inline uint8_t peek_gre_version(const char *data, uint32_t len)
{
    if (len < MIN(sizeof(struct gre0_hdr), sizeof(struct gre1_hdr)))
    {
        return 255;
    }

    uint16_t flag = *(uint16_t *)data;
    return ntohs(flag) & 0x0007;
}

static inline uint16_t peek_gre_proto(const char *data, uint32_t len)
{
    switch (peek_gre_version(data, len))
    {
    case 0:
        return gre0_hdr_get_proto((const struct gre0_hdr *)data);
    case 1:
        return gre1_hdr_get_proto((const struct gre1_hdr *)data);
    default:
        return 0;
    }
}

static inline uint16_t calc_gre_hdr_len(const char *data, uint32_t len)
{
    switch (peek_gre_version(data, len))
    {
    case 0:
        return calc_gre0_hdr_len(data, len);
    case 1:
        return calc_gre1_hdr_len(data, len);
    default:
        return 0;
    }
}

static inline int gre_hdr_to_str(const char *hdr, uint16_t len, char *buf, size_t size)
{
    switch (peek_gre_version(hdr, len))
    {
    case 0:
        return gre0_hdr_to_str((const struct gre0_hdr *)hdr, buf, size);
    case 1:
        return gre1_hdr_to_str((const struct gre1_hdr *)hdr, buf, size);
    default:
        return 0;
    }
}

#ifdef __cplusplus
}
#endif
