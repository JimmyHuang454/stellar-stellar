#pragma once

#ifdef __cplusplus
extern "C"
{
#endif

#include <stdint.h>

const char *packet_parse(struct packet *pkt, const char *data, uint16_t len);
void packet_print(const struct packet *pkt);

#ifdef __cplusplus
}
#endif
