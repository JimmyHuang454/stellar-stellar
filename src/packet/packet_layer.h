#pragma once

#ifdef __cplusplus
extern "C"
{
#endif

#include "stellar/layer.h"

int packet_get_layer_count(const struct packet *pkt);
int packet_get_layer_by_idx(const struct packet *pkt, int idx, struct layer *out);
const struct raw_layer *packet_get_raw_layer(const struct packet *pkt, int idx);
const struct raw_layer *packet_get_innermost_raw_layer(const struct packet *pkt, enum layer_proto proto);
const struct raw_layer *packet_get_outermost_raw_layer(const struct packet *pkt, enum layer_proto proto);

#ifdef __cplusplus
}
#endif
