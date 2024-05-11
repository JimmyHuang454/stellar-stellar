#ifndef _INJECT_PRIV_H
#define _INJECT_PRIV_H

#ifdef __cplusplus
extern "C"
{
#endif

#include "stellar/stellar.h"

// return packet length
int build_tcp_packet(const struct packet *first, uint16_t ip_id, uint8_t ip_ttl,
                     uint32_t tcp_seq, uint32_t tcp_ack, uint8_t tcp_flags, uint16_t tcp_win,
                     const char *tcp_pld, int pld_len, char *pkt_buff, int buff_size);
int build_udp_packet(const struct packet *first, const char *udp_pld, int pld_len, char *pkt_buff, int buff_size);

#ifdef __cplusplus
}
#endif

#endif
