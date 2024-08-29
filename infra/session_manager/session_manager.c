#include <time.h>
#include <stdlib.h>
#include <assert.h>
#include <errno.h>

#include "utils.h"
#include "toml.h"
#include "log_private.h"
#include "packet_helper.h"
#include "packet_filter.h"
#include "session_private.h"
#include "session_pool.h"
#include "session_table.h"
#include "session_timer.h"
#include "session_filter.h"
#include "session_manager.h"
#include "session_transition.h"

#define SESSION_LOG_ERROR(format, ...) STELLAR_LOG_ERROR(__thread_local_logger, "session", format, ##__VA_ARGS__)
#define SESSION_LOG_DEBUG(format, ...) STELLAR_LOG_DEBUG(__thread_local_logger, "session", format, ##__VA_ARGS__)
#define SESSION_LOG_INFO(format, ...) STELLAR_LOG_INFO(__thread_local_logger, "session", format, ##__VA_ARGS__)

struct session_manager
{
     struct list_head evicte_queue;
     struct session_pool *sess_pool;
     struct session_timer *sess_timer;
     struct session_table *tcp_sess_table;
     struct session_table *udp_sess_table;

     struct packet_filter *dup_pkt_filter;
     struct session_filter *evicte_sess_filter;

     struct session_manager_stat stat;
     struct session_manager_config cfg;

     /*
      * only used for session_set_discard() or session_manager record_duplicated_packet(),
      * because the function is called by pluin and has no time input.
      */
     uint64_t now_ms;
     uint64_t last_clean_expired_sess_ts;
     session_id_generate_fn id_generator;
};

#define EVICTE_SESSION_BURST (RX_BURST_MAX)

/******************************************************************************
 * session manager stat macro
 ******************************************************************************/

#define SESS_MGR_STAT_INC(stat, state, proto)  \
     {                                         \
          switch ((state))                     \
          {                                    \
          case SESSION_STATE_OPENING:          \
               (stat)->proto##_sess_opening++; \
               break;                          \
          case SESSION_STATE_ACTIVE:           \
               (stat)->proto##_sess_active++;  \
               break;                          \
          case SESSION_STATE_CLOSING:          \
               (stat)->proto##_sess_closing++; \
               break;                          \
          case SESSION_STATE_DISCARD:          \
               (stat)->proto##_sess_discard++; \
               break;                          \
          case SESSION_STATE_CLOSED:           \
               (stat)->proto##_sess_closed++;  \
               break;                          \
          default:                             \
               break;                          \
          }                                    \
     }

#define SESS_MGR_STAT_DEC(stat, state, proto)  \
     {                                         \
          switch ((state))                     \
          {                                    \
          case SESSION_STATE_OPENING:          \
               (stat)->proto##_sess_opening--; \
               break;                          \
          case SESSION_STATE_ACTIVE:           \
               (stat)->proto##_sess_active--;  \
               break;                          \
          case SESSION_STATE_CLOSING:          \
               (stat)->proto##_sess_closing--; \
               break;                          \
          case SESSION_STATE_DISCARD:          \
               (stat)->proto##_sess_discard--; \
               break;                          \
          case SESSION_STATE_CLOSED:           \
               (stat)->proto##_sess_closed--;  \
               break;                          \
          default:                             \
               break;                          \
          }                                    \
     }

#define SESS_MGR_STAT_UPDATE(stat, curr, next, proto) \
     {                                                \
          if (curr != next)                           \
          {                                           \
               SESS_MGR_STAT_DEC(stat, curr, proto);  \
               SESS_MGR_STAT_INC(stat, next, proto);  \
          }                                           \
     }

/******************************************************************************
 * TCP utils
 ******************************************************************************/

static void tcp_clean(struct session_manager *mgr, struct session *sess)
{
     struct tcp_reassembly *c2s_ssembler = sess->tcp_halfs[FLOW_DIRECTION_C2S].assembler;
     struct tcp_reassembly *s2c_ssembler = sess->tcp_halfs[FLOW_DIRECTION_S2C].assembler;
     struct tcp_segment *seg;
     if (c2s_ssembler)
     {
          while ((seg = tcp_reassembly_expire(c2s_ssembler, UINT64_MAX)))
          {
               session_inc_stat(sess, FLOW_DIRECTION_C2S, STAT_TCP_SEGMENTS_RELEASED, 1);
               session_inc_stat(sess, FLOW_DIRECTION_C2S, STAT_TCP_PAYLOADS_RELEASED, seg->len);
               mgr->stat.tcp_segs_freed++;
               tcp_segment_free(seg);
          }
          tcp_reassembly_free(c2s_ssembler);
     }
     if (s2c_ssembler)
     {
          while ((seg = tcp_reassembly_expire(s2c_ssembler, UINT64_MAX)))
          {
               session_inc_stat(sess, FLOW_DIRECTION_S2C, STAT_TCP_SEGMENTS_RELEASED, 1);
               session_inc_stat(sess, FLOW_DIRECTION_S2C, STAT_TCP_PAYLOADS_RELEASED, seg->len);
               mgr->stat.tcp_segs_freed++;
               tcp_segment_free(seg);
          }
          tcp_reassembly_free(s2c_ssembler);
     }
}

static int tcp_init(struct session_manager *mgr, struct session *sess)
{
     if (!mgr->cfg.tcp_reassembly_enable)
     {
          return 0;
     }

     sess->tcp_halfs[FLOW_DIRECTION_C2S].assembler = tcp_reassembly_new(mgr->cfg.tcp_reassembly_max_timeout_ms, mgr->cfg.tcp_reassembly_max_segments);
     sess->tcp_halfs[FLOW_DIRECTION_S2C].assembler = tcp_reassembly_new(mgr->cfg.tcp_reassembly_max_timeout_ms, mgr->cfg.tcp_reassembly_max_segments);
     if (sess->tcp_halfs[FLOW_DIRECTION_C2S].assembler == NULL || sess->tcp_halfs[FLOW_DIRECTION_S2C].assembler == NULL)
     {
          tcp_clean(mgr, sess);
          return -1;
     }

     SESSION_LOG_DEBUG("session %lu %s new c2s tcp assembler %p, s2c tcp assembler %p",
                       session_get_id(sess), session_get0_readable_addr(sess),
                       sess->tcp_halfs[FLOW_DIRECTION_C2S].assembler,
                       sess->tcp_halfs[FLOW_DIRECTION_S2C].assembler);

     return 0;
}

static void tcp_update(struct session_manager *mgr, struct session *sess, enum flow_direction dir, const struct layer_private *tcp_layer)
{
     struct tcp_segment *seg;
     struct tcphdr *hdr = (struct tcphdr *)tcp_layer->hdr_ptr;
     struct tcp_half *half = &sess->tcp_halfs[dir];
     uint8_t flags = tcp_hdr_get_flags(hdr);
     uint16_t len = tcp_layer->pld_len;

     if ((flags & TH_SYN) && half->isn == 0)
     {
          half->isn = tcp_hdr_get_seq(hdr);
     }
     half->flags = flags;
     half->history |= flags;
     half->seq = tcp_hdr_get_seq(hdr);
     half->ack = tcp_hdr_get_ack(hdr);
     half->len = tcp_layer->pld_len;

     if (!mgr->cfg.tcp_reassembly_enable)
     {
          if (len)
          {
               session_inc_stat(sess, dir, STAT_TCP_SEGMENTS_RECEIVED, 1);
               session_inc_stat(sess, dir, STAT_TCP_PAYLOADS_RECEIVED, len);
               mgr->stat.tcp_segs_input++;

               session_inc_stat(sess, dir, STAT_TCP_SEGMENTS_INORDER, 1);
               session_inc_stat(sess, dir, STAT_TCP_PAYLOADS_INORDER, len);
               mgr->stat.tcp_segs_inorder++;

               half->in_order.data = tcp_layer->pld_ptr;
               half->in_order.len = len;
               half->in_order_ref = 0;
          }
          return;
     }

     if (unlikely(flags & TH_SYN))
     {
          // len > 0 is SYN with data (TCP Fast Open)
          tcp_reassembly_set_recv_next(half->assembler, len ? half->seq : half->seq + 1);
     }

     seg = tcp_reassembly_expire(half->assembler, mgr->now_ms);
     if (seg)
     {
          session_inc_stat(sess, dir, STAT_TCP_SEGMENTS_EXPIRED, 1);
          session_inc_stat(sess, dir, STAT_TCP_PAYLOADS_EXPIRED, seg->len);
          mgr->stat.tcp_segs_timeout++;

          session_inc_stat(sess, dir, STAT_TCP_SEGMENTS_RELEASED, 1);
          session_inc_stat(sess, dir, STAT_TCP_PAYLOADS_RELEASED, seg->len);
          mgr->stat.tcp_segs_freed++;

          tcp_segment_free(seg);
     }

     if (len)
     {
          session_inc_stat(sess, dir, STAT_TCP_SEGMENTS_RECEIVED, 1);
          session_inc_stat(sess, dir, STAT_TCP_PAYLOADS_RECEIVED, len);
          mgr->stat.tcp_segs_input++;

          uint32_t rcv_nxt = tcp_reassembly_get_recv_next(half->assembler);
          // in order
          if (half->seq == rcv_nxt)
          {
               session_inc_stat(sess, dir, STAT_TCP_SEGMENTS_INORDER, 1);
               session_inc_stat(sess, dir, STAT_TCP_PAYLOADS_INORDER, len);
               mgr->stat.tcp_segs_inorder++;

               half->in_order.data = tcp_layer->pld_ptr;
               half->in_order.len = len;
               half->in_order_ref = 0;
               tcp_reassembly_inc_recv_next(half->assembler, len);
          }
          // retransmission
          else if (uint32_before(uint32_add(half->seq, len), rcv_nxt))
          {
               session_inc_stat(sess, dir, STAT_TCP_SEGMENTS_RETRANSMIT, 1);
               session_inc_stat(sess, dir, STAT_TCP_PAYLOADS_RETRANSMIT, len);
               mgr->stat.tcp_segs_retransmited++;
          }
          else if ((seg = tcp_segment_new(half->seq, tcp_layer->pld_ptr, len)))
          {
               switch (tcp_reassembly_push(half->assembler, seg, mgr->now_ms))
               {
               case -2:
                    session_inc_stat(sess, dir, STAT_TCP_SEGMENTS_RETRANSMIT, 1);
                    session_inc_stat(sess, dir, STAT_TCP_PAYLOADS_RETRANSMIT, len);
                    mgr->stat.tcp_segs_retransmited++;
                    tcp_segment_free(seg);
                    break;
               case -1:
                    session_inc_stat(sess, dir, STAT_TCP_SEGMENTS_NOSPACE, 1);
                    session_inc_stat(sess, dir, STAT_TCP_PAYLOADS_NOSPACE, len);
                    mgr->stat.tcp_segs_omitted_too_many++;
                    tcp_segment_free(seg);
                    break;
               case 0:
                    session_inc_stat(sess, dir, STAT_TCP_SEGMENTS_BUFFERED, 1);
                    session_inc_stat(sess, dir, STAT_TCP_PAYLOADS_BUFFERED, len);
                    mgr->stat.tcp_segs_buffered++;
                    break;
               case 1:
                    session_inc_stat(sess, dir, STAT_TCP_SEGMENTS_OVERLAP, 1);
                    session_inc_stat(sess, dir, STAT_TCP_PAYLOADS_OVERLAP, len);
                    mgr->stat.tcp_segs_overlapped++;

                    session_inc_stat(sess, dir, STAT_TCP_SEGMENTS_BUFFERED, 1);
                    session_inc_stat(sess, dir, STAT_TCP_PAYLOADS_BUFFERED, len);
                    mgr->stat.tcp_segs_buffered++;
                    break;
               default:
                    assert(0);
                    break;
               }
          }
          else
          {
               session_inc_stat(sess, dir, STAT_TCP_SEGMENTS_NOSPACE, 1);
               session_inc_stat(sess, dir, STAT_TCP_PAYLOADS_NOSPACE, len);
               mgr->stat.tcp_segs_omitted_too_many++;
          }
     }
}

/******************************************************************************
 * session direction identify
 ******************************************************************************/

static enum flow_direction identify_direction_by_port(uint16_t src_port, uint16_t dst_port)
{
     // big port is client
     if (src_port > dst_port)
     {
          return FLOW_DIRECTION_C2S;
     }
     else if (src_port < dst_port)
     {
          return FLOW_DIRECTION_S2C;
     }
     else
     {
          // if port is equal, first packet is C2S
          return FLOW_DIRECTION_C2S;
     }
}

static enum flow_direction identify_direction_by_history(const struct session *sess, const struct tuple6 *key)
{
     if (tuple6_cmp(session_get_tuple6(sess), key) == 0)
     {
          return FLOW_DIRECTION_C2S;
     }
     else
     {
          return FLOW_DIRECTION_S2C;
     }
}

/******************************************************************************
 * session filter bypass utils
 ******************************************************************************/

// on new session
static int tcp_overload_bypass(struct session_manager *mgr, const struct tuple6 *key)
{
     if (key->ip_proto == IPPROTO_TCP && mgr->stat.tcp_sess_used >= mgr->cfg.max_tcp_session_num)
     {
          mgr->stat.tcp_pkts_bypass_table_full++;
          return 1;
     }
     return 0;
}

static int udp_overload_bypass(struct session_manager *mgr, const struct tuple6 *key)
{
     if (key->ip_proto == IPPROTO_UDP && mgr->stat.udp_sess_used >= mgr->cfg.max_udp_session_num)
     {
          mgr->stat.udp_pkts_bypass_table_full++;
          return 1;
     }
     return 0;
}

static int evicted_session_bypass(struct session_manager *mgr, const struct tuple6 *key)
{
     if (mgr->cfg.evicted_session_filter_enable && session_filter_lookup(mgr->evicte_sess_filter, key, mgr->now_ms))
     {
          mgr->stat.udp_pkts_bypass_session_evicted++;
          return 1;
     }

     return 0;
}

// on update session
static int duplicated_packet_bypass(struct session_manager *mgr, struct session *sess, const struct packet *pkt, const struct tuple6 *key)
{
     if (mgr->cfg.duplicated_packet_filter_enable == 0)
     {
          return 0;
     }

     enum flow_direction dir = identify_direction_by_history(sess, key);
     if (session_get_stat(sess, dir, STAT_RAW_PACKETS_RECEIVED) < 3 || session_has_duplicate_traffic(sess))
     {
          if (packet_filter_lookup(mgr->dup_pkt_filter, pkt, mgr->now_ms))
          {
               session_inc_stat(sess, dir, STAT_DUPLICATE_PACKETS_BYPASS, 1);
               session_inc_stat(sess, dir, STAT_DUPLICATE_BYTES_BYPASS, packet_get_raw_len(pkt));
               switch (session_get_type(sess))
               {
               case SESSION_TYPE_TCP:
                    mgr->stat.tcp_pkts_bypass_duplicated++;
                    break;
               case SESSION_TYPE_UDP:
                    mgr->stat.udp_pkts_bypass_duplicated++;
                    break;
               default:
                    assert(0);
                    break;
               }
               session_set_duplicate_traffic(sess);

               session_set_current_packet(sess, pkt);
               session_set_current_flow_direction(sess, dir);
               return 1;
          }
          else
          {
               packet_filter_add(mgr->dup_pkt_filter, pkt, mgr->now_ms);
               return 0;
          }
     }

     return 0;
}

/******************************************************************************
 * session manager utils
 ******************************************************************************/

static void session_update(struct session_manager *mgr, struct session *sess, enum session_state next_state, const struct packet *pkt, const struct tuple6 *key, enum flow_direction dir)
{
     if (session_get_current_state(sess) == SESSION_STATE_INIT)
     {
          if (mgr->id_generator)
          {
               uint64_t sess_id = mgr->id_generator(mgr->now_ms / 1000);
               session_set_id(sess, sess_id);
          }
          else
          {
               session_set_id(sess, 0);
          }
          enum packet_direction pkt_dir = packet_get_direction(pkt);
          if (dir == FLOW_DIRECTION_C2S)
          {
               session_set_tuple6(sess, key);
               if (pkt_dir == PACKET_DIRECTION_OUTGOING) // Internal -> External
               {
                    session_set_direction(sess, SESSION_DIRECTION_OUTBOUND);
               }
               else
               {
                    session_set_direction(sess, SESSION_DIRECTION_INBOUND);
               }
               tuple6_to_str(key, sess->tuple_str, sizeof(sess->tuple_str));
          }
          else
          {
               struct tuple6 out;
               tuple6_reverse(key, &out);
               session_set_tuple6(sess, &out);
               if (pkt_dir == PACKET_DIRECTION_OUTGOING) // Internal -> External
               {
                    session_set_direction(sess, SESSION_DIRECTION_INBOUND);
               }
               else
               {
                    session_set_direction(sess, SESSION_DIRECTION_OUTBOUND);
               }
               tuple6_to_str(&out, sess->tuple_str, sizeof(sess->tuple_str));
          }

          session_set_timestamp(sess, SESSION_TIMESTAMP_START, mgr->now_ms);
          switch (key->ip_proto)
          {
          case IPPROTO_TCP:
               session_set_type(sess, SESSION_TYPE_TCP);
               break;
          case IPPROTO_UDP:
               session_set_type(sess, SESSION_TYPE_UDP);
               break;
          default:
               assert(0);
               break;
          }
     }

     session_inc_stat(sess, dir, STAT_RAW_PACKETS_RECEIVED, 1);
     session_inc_stat(sess, dir, STAT_RAW_BYTES_RECEIVED, packet_get_raw_len(pkt));

     if (!session_get_first_packet(sess, dir))
     {
          session_set_first_packet(sess, dir, packet_dup(pkt));
          session_set_route_ctx(sess, dir, packet_get_route_ctx(pkt));
          session_set_sids(sess, dir, packet_get_sids(pkt));
     }

     session_set_current_packet(sess, pkt);
     session_set_current_flow_direction(sess, dir);
     session_set_timestamp(sess, SESSION_TIMESTAMP_LAST, mgr->now_ms);
     session_set_current_state(sess, next_state);
}

static void session_manager_evicte_session(struct session_manager *mgr, struct session *sess, int reason)
{
     if (sess == NULL)
     {
          return;
     }

     // when session add to evicted queue, session lifetime is over
     enum session_state curr_state = session_get_current_state(sess);
     enum session_state next_state = session_transition_run(curr_state, reason);
     session_transition_log(sess, curr_state, next_state, reason);
     session_set_current_state(sess, next_state);
     if (!session_get_closing_reason(sess))
     {
          if (reason == PORT_REUSE_EVICT)
          {
               session_set_closing_reason(sess, CLOSING_BY_PORT_REUSE_EVICTED);
          }
          if (reason == LRU_EVICT)
          {
               session_set_closing_reason(sess, CLOSING_BY_LRU_EVICTED);
          }
     }
     session_timer_del(mgr->sess_timer, sess);
     list_add_tail(&sess->evicte, &mgr->evicte_queue);

     switch (session_get_type(sess))
     {
     case SESSION_TYPE_TCP:
          SESSION_LOG_DEBUG("evicte tcp old session: %lu", session_get_id(sess));
          session_table_del(mgr->tcp_sess_table, sess);
          SESS_MGR_STAT_UPDATE(&mgr->stat, curr_state, next_state, tcp);
          mgr->stat.tcp_sess_evicted++;
          break;
     case SESSION_TYPE_UDP:
          SESSION_LOG_DEBUG("evicte udp old session: %lu", session_get_id(sess));
          session_table_del(mgr->udp_sess_table, sess);
          if (mgr->cfg.evicted_session_filter_enable)
          {
               session_filter_add(mgr->evicte_sess_filter, session_get_tuple6(sess), mgr->now_ms);
          }
          SESS_MGR_STAT_UPDATE(&mgr->stat, curr_state, next_state, udp);
          mgr->stat.udp_sess_evicted++;
          break;
     default:
          assert(0);
          break;
     }
}

static struct session *session_manager_lookup_tcp_session(struct session_manager *mgr, const struct packet *pkt, const struct tuple6 *key)
{
     struct session *sess = session_table_find_tuple6(mgr->tcp_sess_table, key, 0);
     if (sess == NULL)
     {
          return NULL;
     }

     const struct layer_private *tcp_layer = packet_get_innermost_layer(pkt, LAYER_PROTO_TCP);
     const struct tcphdr *hdr = (const struct tcphdr *)tcp_layer->hdr_ptr;
     uint8_t flags = tcp_hdr_get_flags(hdr);
     if ((flags & TH_SYN) == 0)
     {
          return sess;
     }

     enum flow_direction dir = identify_direction_by_history(sess, key);
     struct tcp_half *half = &sess->tcp_halfs[dir];
     if ((half->isn && half->isn != tcp_hdr_get_seq(hdr)) ||     // recv SYN with different ISN
         ((half->history & TH_FIN) || (half->history & TH_RST))) // recv SYN after FIN or RST
     {
          // TCP port reuse, evict old session
          session_manager_evicte_session(mgr, sess, PORT_REUSE_EVICT);
          return NULL;
     }
     else
     {
          // TCP SYN retransmission
          return sess;
     }
}

static struct session *session_manager_new_tcp_session(struct session_manager *mgr, const struct packet *pkt, const struct tuple6 *key)
{
     const struct layer_private *tcp_layer = packet_get_innermost_layer(pkt, LAYER_PROTO_TCP);
     const struct tcphdr *hdr = (const struct tcphdr *)tcp_layer->hdr_ptr;
     uint8_t flags = tcp_hdr_get_flags(hdr);
     if (!(flags & TH_SYN))
     {
          mgr->stat.tcp_pkts_bypass_session_not_found++;
          return NULL;
     }

     // tcp table full evict old session
     if (mgr->cfg.tcp_overload_evict_old_sess && mgr->stat.tcp_sess_used >= mgr->cfg.max_tcp_session_num - EVICTE_SESSION_BURST)
     {
          struct session *evic_sess = session_table_find_lru(mgr->tcp_sess_table);
          session_manager_evicte_session(mgr, evic_sess, LRU_EVICT);
     }

     enum flow_direction dir = (flags & TH_ACK) ? FLOW_DIRECTION_S2C : FLOW_DIRECTION_C2S;
     struct session *sess = session_pool_pop(mgr->sess_pool);
     if (sess == NULL)
     {
          assert(0);
          return NULL;
     }
     session_init(sess);
     sess->mgr = mgr;
     sess->mgr_stat = &mgr->stat;

     enum session_state next_state = session_transition_run(SESSION_STATE_INIT, TCP_SYN);
     session_update(mgr, sess, next_state, pkt, key, dir);
     session_transition_log(sess, SESSION_STATE_INIT, next_state, TCP_SYN);

     if (tcp_init(mgr, sess) == -1)
     {
          assert(0);
          session_pool_push(mgr->sess_pool, sess);
          return NULL;
     }
     tcp_update(mgr, sess, dir, tcp_layer);

     uint64_t timeout = (flags & TH_ACK) ? mgr->cfg.tcp_handshake_timeout_ms : mgr->cfg.tcp_init_timeout_ms;
     session_timer_update(mgr->sess_timer, sess, mgr->now_ms + timeout);
     session_table_add(mgr->tcp_sess_table, sess);

     if (mgr->cfg.duplicated_packet_filter_enable)
     {
          packet_filter_add(mgr->dup_pkt_filter, pkt, mgr->now_ms);
     }

     SESS_MGR_STAT_INC(&mgr->stat, next_state, tcp);
     mgr->stat.tcp_sess_used++;
     mgr->stat.history_tcp_sessions++;

     return sess;
}

static struct session *session_manager_new_udp_session(struct session_manager *mgr, const struct packet *pkt, const struct tuple6 *key)
{
     // udp table full evict old session
     if (mgr->cfg.udp_overload_evict_old_sess && mgr->stat.udp_sess_used >= mgr->cfg.max_udp_session_num - EVICTE_SESSION_BURST)
     {
          struct session *evic_sess = session_table_find_lru(mgr->udp_sess_table);
          session_manager_evicte_session(mgr, evic_sess, LRU_EVICT);
     }

     struct session *sess = session_pool_pop(mgr->sess_pool);
     if (sess == NULL)
     {
          assert(sess);
          return NULL;
     }
     session_init(sess);
     sess->mgr = mgr;
     sess->mgr_stat = &mgr->stat;

     enum flow_direction dir = identify_direction_by_port(ntohs(key->src_port), ntohs(key->dst_port));
     enum session_state next_state = session_transition_run(SESSION_STATE_INIT, UDP_DATA);
     session_update(mgr, sess, next_state, pkt, key, dir);
     session_transition_log(sess, SESSION_STATE_INIT, next_state, UDP_DATA);

     session_timer_update(mgr->sess_timer, sess, mgr->now_ms + mgr->cfg.udp_data_timeout_ms);
     session_table_add(mgr->udp_sess_table, sess);

     SESS_MGR_STAT_INC(&mgr->stat, next_state, udp);
     mgr->stat.udp_sess_used++;
     mgr->stat.history_udp_sessions++;

     return sess;
}

static int session_manager_update_tcp_session(struct session_manager *mgr, struct session *sess, const struct packet *pkt, const struct tuple6 *key)
{
     const struct layer_private *tcp_layer = packet_get_innermost_layer(pkt, LAYER_PROTO_TCP);
     const struct tcphdr *hdr = (const struct tcphdr *)tcp_layer->hdr_ptr;
     enum flow_direction dir = identify_direction_by_history(sess, key);
     uint8_t flags = tcp_hdr_get_flags(hdr);
     int inputs = 0;
     inputs |= (flags & TH_SYN) ? TCP_SYN : NONE;
     inputs |= (flags & TH_FIN) ? TCP_FIN : NONE;
     inputs |= (flags & TH_RST) ? TCP_RST : NONE;
     inputs |= tcp_layer->pld_len ? TCP_DATA : NONE;

     // update state
     enum session_state curr_state = session_get_current_state(sess);
     enum session_state next_state = session_transition_run(curr_state, inputs);

     // update session
     session_update(mgr, sess, next_state, pkt, key, dir);
     session_transition_log(sess, curr_state, next_state, inputs);

     // update tcp
     tcp_update(mgr, sess, dir, tcp_layer);

     // set closing reason
     if (next_state == SESSION_STATE_CLOSING && !session_get_closing_reason(sess))
     {
          if (flags & TH_FIN)
          {
               session_set_closing_reason(sess, (dir == FLOW_DIRECTION_C2S ? CLOSING_BY_CLIENT_FIN : CLOSING_BY_SERVER_FIN));
          }
          if (flags & TH_RST)
          {
               session_set_closing_reason(sess, (dir == FLOW_DIRECTION_C2S ? CLOSING_BY_CLIENT_RST : CLOSING_BY_SERVER_RST));
          }
     }

     // update timeout
     struct tcp_half *curr = &sess->tcp_halfs[dir];
     struct tcp_half *peer = &sess->tcp_halfs[(dir == FLOW_DIRECTION_C2S ? FLOW_DIRECTION_S2C : FLOW_DIRECTION_C2S)];
     uint64_t timeout = 0;
     switch (next_state)
     {
     case SESSION_STATE_OPENING:
          if (flags & TH_SYN)
          {
               timeout = (flags & TH_ACK) ? mgr->cfg.tcp_handshake_timeout_ms : mgr->cfg.tcp_init_timeout_ms;
          }
          else
          {
               timeout = mgr->cfg.tcp_data_timeout_ms;
          }
          break;
     case SESSION_STATE_ACTIVE:
          timeout = mgr->cfg.tcp_data_timeout_ms;
          break;
     case SESSION_STATE_CLOSING:
          if (flags & TH_FIN)
          {
               timeout = (peer->history & TH_FIN) ? mgr->cfg.tcp_time_wait_timeout_ms : mgr->cfg.tcp_half_closed_timeout_ms;
          }
          else if (flags & TH_RST)
          {
               // if fin is received, the expected sequence number should be increased by 1
               uint32_t expected = (peer->history & TH_FIN) ? peer->ack + 1 : peer->ack;
               timeout = (expected == curr->seq) ? mgr->cfg.tcp_time_wait_timeout_ms : mgr->cfg.tcp_unverified_rst_timeout_ms;
          }
          else
          {
               timeout = mgr->cfg.tcp_data_timeout_ms;
          }
          break;
     case SESSION_STATE_DISCARD:
          timeout = mgr->cfg.tcp_discard_timeout_ms;
          break;
     default:
          assert(0);
          break;
     }
     session_timer_update(mgr->sess_timer, sess, mgr->now_ms + timeout);

     SESS_MGR_STAT_UPDATE(&mgr->stat, curr_state, next_state, tcp);

     return 0;
}

static int session_manager_update_udp_session(struct session_manager *mgr, struct session *sess, const struct packet *pkt, const struct tuple6 *key)
{
     enum flow_direction dir = identify_direction_by_history(sess, key);
     enum session_state curr_state = session_get_current_state(sess);
     enum session_state next_state = session_transition_run(curr_state, UDP_DATA);
     session_update(mgr, sess, next_state, pkt, key, dir);
     session_transition_log(sess, curr_state, next_state, UDP_DATA);

     if (session_get_current_state(sess) == SESSION_STATE_DISCARD)
     {
          session_timer_update(mgr->sess_timer, sess, mgr->now_ms + mgr->cfg.udp_discard_timeout_ms);
     }
     else
     {
          session_timer_update(mgr->sess_timer, sess, mgr->now_ms + mgr->cfg.udp_data_timeout_ms);
     }

     SESS_MGR_STAT_UPDATE(&mgr->stat, curr_state, next_state, udp);

     return 0;
}

static inline uint8_t ipv4_in_range(const struct in_addr *addr, const struct in_addr *start, const struct in_addr *end)
{
     return (memcmp(addr, start, sizeof(struct in_addr)) >= 0 && memcmp(addr, end, sizeof(struct in_addr)) <= 0);
}

static inline uint8_t ipv6_in_range(const struct in6_addr *addr, const struct in6_addr *start, const struct in6_addr *end)
{
     return (memcmp(addr, start, sizeof(struct in6_addr)) >= 0 && memcmp(addr, end, sizeof(struct in6_addr)) <= 0);
}

/******************************************************************************
 * session manager public API
 ******************************************************************************/

#define PARSE_AND_CHECK_NUM(table, key, val, min, max)                                                                        \
     do                                                                                                                       \
     {                                                                                                                        \
          const char *ptr = toml_raw_in(table, (key));                                                                        \
          if (ptr == NULL)                                                                                                    \
          {                                                                                                                   \
               SESSION_LOG_ERROR("config file missing session_manager.%s", (key));                                            \
               goto error_out;                                                                                                \
          }                                                                                                                   \
          (val) = atoll(ptr);                                                                                                 \
          if ((val) < (min) || (val) > (max))                                                                                 \
          {                                                                                                                   \
               SESSION_LOG_ERROR("invalid session_manager.%s: %lu, supported range: [%lu, %lu]", (key), (val), (min), (max)); \
               goto error_out;                                                                                                \
          }                                                                                                                   \
     } while (0)

#define PARSE_AND_CHECK_DOUBLE(table, key, val, min, max)                                                                   \
     do                                                                                                                     \
     {                                                                                                                      \
          const char *ptr = toml_raw_in(table, (key));                                                                      \
          if (ptr == NULL)                                                                                                  \
          {                                                                                                                 \
               SESSION_LOG_ERROR("config file missing session_manager.%s", (key));                                          \
               goto error_out;                                                                                              \
          }                                                                                                                 \
          (val) = atof(ptr);                                                                                                \
          if ((val) < (min) || (val) > (max))                                                                               \
          {                                                                                                                 \
               SESSION_LOG_ERROR("invalid session_manager.%s: %lu, supported range: [%f, %f]", (key), (val), (min), (max)); \
               goto error_out;                                                                                              \
          }                                                                                                                 \
     } while (0)

int session_manager_config_load(struct session_manager_config *cfg, const char *toml_file)
{
     int ret = -1;
     char errbuf[200];
     FILE *fp = NULL;
     toml_table_t *root = NULL;
     toml_table_t *table = NULL;

     uint64_t zero = 0; // make compiler happy

     fp = fopen(toml_file, "r");
     if (fp == NULL)
     {
          SESSION_LOG_ERROR("config file %s open failed, %s", toml_file, strerror(errno));
          goto error_out;
     }

     root = toml_parse_file(fp, errbuf, sizeof(errbuf));
     if (root == NULL)
     {
          SESSION_LOG_ERROR("config file %s parse failed, %s", toml_file, errbuf);
          goto error_out;
     }

     table = toml_table_in(root, "session_manager");
     if (table == NULL)
     {
          SESSION_LOG_ERROR("config file %s missing session_manager", toml_file);
          goto error_out;
     }

     // max session number
     PARSE_AND_CHECK_NUM(table, "max_tcp_session_num", cfg->max_tcp_session_num, EVICTE_SESSION_BURST * 2, UINT64_MAX);
     PARSE_AND_CHECK_NUM(table, "max_udp_session_num", cfg->max_udp_session_num, EVICTE_SESSION_BURST * 2, UINT64_MAX);

     // session overload
     PARSE_AND_CHECK_NUM(table, "tcp_overload_evict_old_sess", cfg->tcp_overload_evict_old_sess, zero, 1);
     PARSE_AND_CHECK_NUM(table, "udp_overload_evict_old_sess", cfg->udp_overload_evict_old_sess, zero, 1);

     // TCP timeout
     PARSE_AND_CHECK_NUM(table, "tcp_init_timeout_ms", cfg->tcp_init_timeout_ms, 1, 60000);
     PARSE_AND_CHECK_NUM(table, "tcp_handshake_timeout_ms", cfg->tcp_handshake_timeout_ms, 1, 60000);
     PARSE_AND_CHECK_NUM(table, "tcp_data_timeout_ms", cfg->tcp_data_timeout_ms, 1, 15999999000);
     PARSE_AND_CHECK_NUM(table, "tcp_half_closed_timeout_ms", cfg->tcp_half_closed_timeout_ms, 1, 604800000);
     PARSE_AND_CHECK_NUM(table, "tcp_time_wait_timeout_ms", cfg->tcp_time_wait_timeout_ms, 1, 60000);
     PARSE_AND_CHECK_NUM(table, "tcp_discard_timeout_ms", cfg->tcp_discard_timeout_ms, 1, 15999999000);
     PARSE_AND_CHECK_NUM(table, "tcp_unverified_rst_timeout_ms", cfg->tcp_unverified_rst_timeout_ms, 1, 60000);

     // UDP timeout
     PARSE_AND_CHECK_NUM(table, "udp_data_timeout_ms", cfg->udp_data_timeout_ms, 1, 15999999000);
     PARSE_AND_CHECK_NUM(table, "udp_discard_timeout_ms", cfg->udp_discard_timeout_ms, 1, 15999999000);

     // limit
     PARSE_AND_CHECK_NUM(table, "session_expire_polling_interval_ms", cfg->session_expire_polling_interval_ms, zero, 60000);
     PARSE_AND_CHECK_NUM(table, "session_expire_polling_limit", cfg->session_expire_polling_limit, 1, 1024);

     // duplicated packet filter
     PARSE_AND_CHECK_NUM(table, "duplicated_packet_filter_enable", cfg->duplicated_packet_filter_enable, zero, 1);
     PARSE_AND_CHECK_NUM(table, "duplicated_packet_filter_capacity", cfg->duplicated_packet_filter_capacity, 1, 4294967295);
     PARSE_AND_CHECK_NUM(table, "duplicated_packet_filter_timeout_ms", cfg->duplicated_packet_filter_timeout_ms, 1, 60000);
     PARSE_AND_CHECK_DOUBLE(table, "duplicated_packet_filter_error_rate", cfg->duplicated_packet_filter_error_rate, 0.0, 1.0);

     // eviction session filter
     PARSE_AND_CHECK_NUM(table, "evicted_session_filter_enable", cfg->evicted_session_filter_enable, zero, 1);
     PARSE_AND_CHECK_NUM(table, "evicted_session_filter_capacity", cfg->evicted_session_filter_capacity, 1, 4294967295);
     PARSE_AND_CHECK_NUM(table, "evicted_session_filter_timeout_ms", cfg->evicted_session_filter_timeout_ms, 1, 60000);
     PARSE_AND_CHECK_DOUBLE(table, "evicted_session_filter_error_rate", cfg->evicted_session_filter_error_rate, 0.0, 1.0);

     // TCP reassembly
     PARSE_AND_CHECK_NUM(table, "tcp_reassembly_enable", cfg->tcp_reassembly_enable, zero, 1);
     PARSE_AND_CHECK_NUM(table, "tcp_reassembly_max_timeout_ms", cfg->tcp_reassembly_max_timeout_ms, 1, 60000);
     PARSE_AND_CHECK_NUM(table, "tcp_reassembly_max_segments", cfg->tcp_reassembly_max_segments, 1, 512);

     ret = 0;
error_out:
     if (root)
     {
          toml_free(root);
     }
     if (fp)
     {
          fclose(fp);
     }

     return ret;
}

struct session_manager_config *session_manager_config_new(const char *toml_file)
{
     if (toml_file == NULL)
     {
          return NULL;
     }

     struct session_manager_config *cfg = (struct session_manager_config *)calloc(1, sizeof(struct session_manager_config));
     if (cfg == NULL)
     {
          return NULL;
     }

     if (session_manager_config_load(cfg, toml_file) == -1)
     {
          session_manager_config_free(cfg);
          return NULL;
     }

     return cfg;
}

void session_manager_config_free(struct session_manager_config *cfg)
{
     if (cfg)
     {
          free(cfg);
          cfg = NULL;
     }
}

void session_manager_config_print(struct session_manager_config *cfg)
{
     if (cfg)
     {
          // max session number
          SESSION_LOG_INFO("session_manager.max_tcp_session_num                 : %lu", cfg->max_tcp_session_num);
          SESSION_LOG_INFO("session_manager.max_udp_session_num                 : %lu", cfg->max_udp_session_num);

          // session overload
          SESSION_LOG_INFO("session_manager.tcp_overload_evict_old_sess         : %d", cfg->tcp_overload_evict_old_sess);
          SESSION_LOG_INFO("session_manager.udp_overload_evict_old_sess         : %d", cfg->udp_overload_evict_old_sess);

          // TCP timeout
          SESSION_LOG_INFO("session_manager.tcp_init_timeout_ms                 : %lu", cfg->tcp_init_timeout_ms);
          SESSION_LOG_INFO("session_manager.tcp_handshake_timeout_ms            : %lu", cfg->tcp_handshake_timeout_ms);
          SESSION_LOG_INFO("session_manager.tcp_data_timeout_ms                 : %lu", cfg->tcp_data_timeout_ms);
          SESSION_LOG_INFO("session_manager.tcp_half_closed_timeout_ms          : %lu", cfg->tcp_half_closed_timeout_ms);
          SESSION_LOG_INFO("session_manager.tcp_time_wait_timeout_ms            : %lu", cfg->tcp_time_wait_timeout_ms);
          SESSION_LOG_INFO("session_manager.tcp_discard_timeout_ms              : %lu", cfg->tcp_discard_timeout_ms);
          SESSION_LOG_INFO("session_manager.tcp_unverified_rst_timeout_ms       : %lu", cfg->tcp_unverified_rst_timeout_ms);

          // UDP timeout
          SESSION_LOG_INFO("session_manager.udp_data_timeout_ms                 : %lu", cfg->udp_data_timeout_ms);
          SESSION_LOG_INFO("session_manager.udp_discard_timeout_ms              : %lu", cfg->udp_discard_timeout_ms);

          // limit
          SESSION_LOG_INFO("session_manager.session_expire_polling_interval_ms  : %lu", cfg->session_expire_polling_interval_ms);
          SESSION_LOG_INFO("session_manager.session_expire_polling_limit        : %lu", cfg->session_expire_polling_limit);

          // duplicated packet filter
          SESSION_LOG_INFO("session_manager.duplicated_packet_filter_enable     : %d", cfg->duplicated_packet_filter_enable);
          SESSION_LOG_INFO("session_manager.duplicated_packet_filter_capacity   : %lu", cfg->duplicated_packet_filter_capacity);
          SESSION_LOG_INFO("session_manager.duplicated_packet_filter_timeout_ms : %lu", cfg->duplicated_packet_filter_timeout_ms);
          SESSION_LOG_INFO("session_manager.duplicated_packet_filter_error_rate : %f", cfg->duplicated_packet_filter_error_rate);

          // eviction session filter
          SESSION_LOG_INFO("session_manager.evicted_session_filter_enable       : %d", cfg->evicted_session_filter_enable);
          SESSION_LOG_INFO("session_manager.evicted_session_filter_capacity     : %lu", cfg->evicted_session_filter_capacity);
          SESSION_LOG_INFO("session_manager.evicted_session_filter_timeout_ms   : %lu", cfg->evicted_session_filter_timeout_ms);
          SESSION_LOG_INFO("session_manager.evicted_session_filter_error_rate   : %f", cfg->evicted_session_filter_error_rate);

          // TCP reassembly
          SESSION_LOG_INFO("session_manager.tcp_reassembly_enable               : %d", cfg->tcp_reassembly_enable);
          SESSION_LOG_INFO("session_manager.tcp_reassembly_max_timeout_ms       : %lu", cfg->tcp_reassembly_max_timeout_ms);
          SESSION_LOG_INFO("session_manager.tcp_reassembly_max_segments         : %lu", cfg->tcp_reassembly_max_segments);
     }
}

struct session_manager *session_manager_new(const struct session_manager_config *cfg, uint64_t now_ms)
{
     struct session_manager *mgr = (struct session_manager *)calloc(1, sizeof(struct session_manager));
     if (mgr == NULL)
     {
          return NULL;
     }
     memcpy(&mgr->cfg, cfg, sizeof(struct session_manager_config));

     mgr->sess_pool = session_pool_new(mgr->cfg.max_tcp_session_num + mgr->cfg.max_udp_session_num);
     mgr->tcp_sess_table = session_table_new();
     mgr->udp_sess_table = session_table_new();
     mgr->sess_timer = session_timer_new(now_ms);
     if (mgr->sess_pool == NULL || mgr->tcp_sess_table == NULL || mgr->udp_sess_table == NULL || mgr->sess_timer == NULL)
     {
          goto error;
     }
     if (mgr->cfg.evicted_session_filter_enable)
     {
          mgr->evicte_sess_filter = session_filter_new(mgr->cfg.evicted_session_filter_capacity,
                                                       mgr->cfg.evicted_session_filter_timeout_ms,
                                                       mgr->cfg.evicted_session_filter_error_rate, now_ms);
          if (mgr->evicte_sess_filter == NULL)
          {
               goto error;
          }
     }
     if (mgr->cfg.duplicated_packet_filter_enable)
     {
          mgr->dup_pkt_filter = packet_filter_new(mgr->cfg.duplicated_packet_filter_capacity,
                                                  mgr->cfg.duplicated_packet_filter_timeout_ms,
                                                  mgr->cfg.duplicated_packet_filter_error_rate, now_ms);
          if (mgr->dup_pkt_filter == NULL)
          {
               goto error;
          }
     }

     INIT_LIST_HEAD(&mgr->evicte_queue);
     session_transition_init();
     mgr->now_ms = now_ms;
     mgr->last_clean_expired_sess_ts = now_ms;

     return mgr;

error:
     session_manager_free(mgr);
     return NULL;
}

void session_manager_free(struct session_manager *mgr)
{
     struct session *sess;
     if (mgr)
     {
          // free all evicted session
          while (!list_empty(&mgr->evicte_queue))
          {
               sess = list_first_entry(&mgr->evicte_queue, struct session, evicte);
               list_del(&sess->evicte);
               session_manager_free_session(mgr, sess);
          }
          // free all udp session
          while (mgr->udp_sess_table && (sess = session_table_find_lru(mgr->udp_sess_table)))
          {
               session_manager_free_session(mgr, sess);
          }
          // free all tcp session
          while (mgr->tcp_sess_table && (sess = session_table_find_lru(mgr->tcp_sess_table)))
          {
               session_manager_free_session(mgr, sess);
          }
          if (mgr->cfg.evicted_session_filter_enable)
          {
               session_filter_free(mgr->evicte_sess_filter);
          }
          if (mgr->cfg.duplicated_packet_filter_enable)
          {
               packet_filter_free(mgr->dup_pkt_filter);
          }
          session_timer_free(mgr->sess_timer);
          session_table_free(mgr->udp_sess_table);
          session_table_free(mgr->tcp_sess_table);
          session_pool_free(mgr->sess_pool);
          free(mgr);
          mgr = NULL;
     }
}

void session_manager_set_session_id_generator(struct session_manager *mgr, session_id_generate_fn generator)
{
     mgr->id_generator = generator;
}

void session_manager_record_duplicated_packet(struct session_manager *mgr, const struct packet *pkt)
{
     if (mgr->cfg.duplicated_packet_filter_enable)
     {
          packet_filter_add(mgr->dup_pkt_filter, pkt, mgr->now_ms);
     }
}

struct session *session_manager_new_session(struct session_manager *mgr, const struct packet *pkt, uint64_t now_ms)
{
     mgr->now_ms = now_ms;

     struct tuple6 key;
     if (packet_get_innermost_tuple6(pkt, &key))
     {
          return NULL;
     }
     switch (key.ip_proto)
     {
     case IPPROTO_TCP:
          if (tcp_overload_bypass(mgr, &key))
          {
               return NULL;
          }
          return session_manager_new_tcp_session(mgr, pkt, &key);
     case IPPROTO_UDP:
          if (udp_overload_bypass(mgr, &key))
          {
               return NULL;
          }
          if (evicted_session_bypass(mgr, &key))
          {
               return NULL;
          }
          return session_manager_new_udp_session(mgr, pkt, &key);
     default:
          return NULL;
     }
}

void session_manager_free_session(struct session_manager *mgr, struct session *sess)
{
     if (sess)
     {
          SESSION_LOG_DEBUG("session %lu closed (%s)", session_get_id(sess), closing_reason_to_str(session_get_closing_reason(sess)));

          session_timer_del(mgr->sess_timer, sess);
          switch (session_get_type(sess))
          {
          case SESSION_TYPE_TCP:
               tcp_clean(mgr, sess);
               if (session_table_find_sessid(mgr->tcp_sess_table, session_get_id(sess), 0) == sess)
               {
                    session_table_del(mgr->tcp_sess_table, sess);
               }
               SESS_MGR_STAT_DEC(&mgr->stat, session_get_current_state(sess), tcp);
               mgr->stat.tcp_sess_used--;
               break;
          case SESSION_TYPE_UDP:
               if (session_table_find_sessid(mgr->udp_sess_table, session_get_id(sess), 0) == sess)
               {
                    session_table_del(mgr->udp_sess_table, sess);
               }
               SESS_MGR_STAT_DEC(&mgr->stat, session_get_current_state(sess), udp);
               mgr->stat.udp_sess_used--;
               break;
          default:
               assert(0);
               break;
          }

          packet_free((struct packet *)session_get_first_packet(sess, FLOW_DIRECTION_C2S));
          packet_free((struct packet *)session_get_first_packet(sess, FLOW_DIRECTION_S2C));
          session_set_first_packet(sess, FLOW_DIRECTION_C2S, NULL);
          session_set_first_packet(sess, FLOW_DIRECTION_S2C, NULL);
          session_clear_route_ctx(sess, FLOW_DIRECTION_C2S);
          session_clear_route_ctx(sess, FLOW_DIRECTION_S2C);
          session_clear_sids(sess, FLOW_DIRECTION_C2S);
          session_clear_sids(sess, FLOW_DIRECTION_S2C);
          session_set_current_state(sess, SESSION_STATE_INIT);
          session_set_current_packet(sess, NULL);
          session_set_current_flow_direction(sess, FLOW_DIRECTION_NONE);
          session_pool_push(mgr->sess_pool, sess);
          sess = NULL;
     }
}

struct session *session_manager_lookup_session_by_packet(struct session_manager *mgr, const struct packet *pkt)
{
     struct tuple6 key;
     if (packet_get_innermost_tuple6(pkt, &key))
     {
          return NULL;
     }
     switch (key.ip_proto)
     {
     case IPPROTO_UDP:
          return session_table_find_tuple6(mgr->udp_sess_table, &key, 0);
     case IPPROTO_TCP:
          return session_manager_lookup_tcp_session(mgr, pkt, &key);
     default:
          return NULL;
     }
}

struct session *session_manager_lookup_session_by_id(struct session_manager *mgr, uint64_t sess_id)
{
     struct session *sess = NULL;
     sess = session_table_find_sessid(mgr->tcp_sess_table, sess_id, 1);
     if (sess)
     {
          return sess;
     }

     sess = session_table_find_sessid(mgr->udp_sess_table, sess_id, 1);
     if (sess)
     {
          return sess;
     }

     return NULL;
}

int session_manager_update_session(struct session_manager *mgr, struct session *sess, const struct packet *pkt, uint64_t now_ms)
{
     mgr->now_ms = now_ms;

     struct tuple6 key;
     if (packet_get_innermost_tuple6(pkt, &key))
     {
          return -1;
     }
     if (duplicated_packet_bypass(mgr, sess, pkt, &key))
     {
          return -1;
     }
     switch (session_get_type(sess))
     {
     case SESSION_TYPE_TCP:
          return session_manager_update_tcp_session(mgr, sess, pkt, &key);
     case SESSION_TYPE_UDP:
          return session_manager_update_udp_session(mgr, sess, pkt, &key);
     default:
          return -1;
     }
}

struct session *session_manager_get_expired_session(struct session_manager *mgr, uint64_t now_ms)
{
     mgr->now_ms = now_ms;

     struct session *sess = session_timer_expire(mgr->sess_timer, now_ms);
     if (sess)
     {
          enum session_state curr_state = session_get_current_state(sess);
          enum session_state next_state = session_transition_run(curr_state, TIMEOUT);
          session_transition_log(sess, curr_state, next_state, TIMEOUT);
          session_set_current_state(sess, next_state);

          switch (session_get_type(sess))
          {
          case SESSION_TYPE_TCP:
               SESS_MGR_STAT_UPDATE(&mgr->stat, curr_state, next_state, tcp);
               break;
          case SESSION_TYPE_UDP:
               SESS_MGR_STAT_UPDATE(&mgr->stat, curr_state, next_state, udp);
               break;
          default:
               assert(0);
               break;
          }

          // next state is closed, need to free session
          if (next_state == SESSION_STATE_CLOSED)
          {
               if (!session_get_closing_reason(sess))
               {
                    session_set_closing_reason(sess, CLOSING_BY_TIMEOUT);
               }
               return sess;
          }
          // next state is closing, only update timeout
          else
          {
               switch (session_get_type(sess))
               {
               case SESSION_TYPE_TCP:
                    session_timer_update(mgr->sess_timer, sess, now_ms + mgr->cfg.tcp_data_timeout_ms);
                    break;
               case SESSION_TYPE_UDP:
                    session_timer_update(mgr->sess_timer, sess, now_ms + mgr->cfg.udp_data_timeout_ms);
                    break;
               default:
                    assert(0);
                    break;
               }
               return NULL;
          }
     }

     return NULL;
}

struct session *session_manager_get_evicted_session(struct session_manager *mgr)
{
     if (list_empty(&mgr->evicte_queue))
     {
          return NULL;
     }
     else
     {
          struct session *sess = list_first_entry(&mgr->evicte_queue, struct session, evicte);
          list_del(&sess->evicte);
          return sess;
     }
}

// array_size at least EVICTE_SESSION_BURST, suggest 2 * EVICTE_SESSION_BURST
uint64_t session_manager_clean_session(struct session_manager *mgr, uint64_t now_ms, struct session *cleaned_sess[], uint64_t array_size)
{
     mgr->now_ms = now_ms;
     struct session *sess = NULL;
     uint64_t cleaned_sess_num = 0;
     uint64_t expired_sess_num = 0;

     uint8_t expired_sess_canbe_clean = 0;
     if (now_ms - mgr->last_clean_expired_sess_ts >= mgr->cfg.session_expire_polling_interval_ms)
     {
          expired_sess_canbe_clean = 1;
     }

     for (uint64_t i = 0; i < array_size; i++)
     {
          // frist clean evicted session
          sess = session_manager_get_evicted_session(mgr);
          if (sess)
          {
               cleaned_sess[cleaned_sess_num++] = sess;
          }
          // then clean expired session
          else
          {
               if (expired_sess_canbe_clean && expired_sess_num < mgr->cfg.session_expire_polling_limit)
               {
                    mgr->last_clean_expired_sess_ts = now_ms;
                    sess = session_manager_get_expired_session(mgr, now_ms);
                    if (sess)
                    {
                         cleaned_sess[cleaned_sess_num++] = sess;
                         expired_sess_num++;
                    }
                    else
                    {
                         break;
                    }
               }
               else
               {
                    break;
               }
          }
     }

     return cleaned_sess_num;
}

uint64_t session_manager_get_expire_interval(struct session_manager *mgr)
{
     return session_timer_next_expire_interval(mgr->sess_timer);
}

struct session_manager_stat *session_manager_stat(struct session_manager *mgr)
{
     return &mgr->stat;
}

void session_set_discard(struct session *sess)
{
     struct session_manager *mgr = sess->mgr;
     enum session_type type = session_get_type(sess);
     enum session_state curr_state = session_get_current_state(sess);
     enum session_state next_state = session_transition_run(curr_state, USER_CLOSE);
     session_transition_log(sess, curr_state, next_state, USER_CLOSE);
     session_set_current_state(sess, next_state);

     switch (type)
     {
     case SESSION_TYPE_TCP:
          session_timer_update(mgr->sess_timer, sess, mgr->now_ms + mgr->cfg.tcp_discard_timeout_ms);
          SESS_MGR_STAT_UPDATE(&mgr->stat, curr_state, next_state, tcp);
          break;
     case SESSION_TYPE_UDP:
          session_timer_update(mgr->sess_timer, sess, mgr->now_ms + mgr->cfg.udp_discard_timeout_ms);
          SESS_MGR_STAT_UPDATE(&mgr->stat, curr_state, next_state, udp);
          break;
     default:
          assert(0);
          break;
     }
}

uint64_t session_manager_scan(const struct session_manager *mgr, const struct session_scan_opts *opts, uint64_t mached_sess_ids[], uint64_t array_size)
{
     uint64_t capacity = 0;
     uint64_t max_loop = 0;
     uint64_t mached_sess_num = 0;
     const struct session *sess = NULL;
     const struct tuple6 *tuple = NULL;

     if (mgr == NULL || opts == NULL || mached_sess_ids == NULL || array_size == 0)
     {
          return mached_sess_num;
     }
     if (opts->count == 0)
     {
          return mached_sess_num;
     }
     capacity = session_pool_capacity_size(mgr->sess_pool);
     if (opts->cursor >= capacity)
     {
          return mached_sess_num;
     }

     max_loop = MIN(capacity, opts->cursor + opts->count);
     for (uint64_t i = opts->cursor; i < max_loop; i++)
     {
          sess = session_pool_get0(mgr->sess_pool, i);
          tuple = session_get_tuple6(sess);
          if (session_get_current_state(sess) == SESSION_STATE_INIT)
          {
               continue;
          }

          if ((opts->flags & SESSION_SCAN_TYPE) && opts->type != session_get_type(sess))
          {
               continue;
          }
          if ((opts->flags & SESSION_SCAN_STATE) && opts->state != session_get_current_state(sess))
          {
               continue;
          }
          if ((opts->flags & SESSION_SCAN_CREATE_TIME) &&
              (session_get_timestamp(sess, SESSION_TIMESTAMP_START) < opts->create_time_ms[0] ||
               session_get_timestamp(sess, SESSION_TIMESTAMP_START) > opts->create_time_ms[1]))
          {
               continue;
          }
          if ((opts->flags & SESSION_SCAN_LAST_PKT_TIME) &&
              (session_get_timestamp(sess, SESSION_TIMESTAMP_LAST) < opts->last_pkt_time_ms[0] ||
               session_get_timestamp(sess, SESSION_TIMESTAMP_LAST) > opts->last_pkt_time_ms[1]))
          {
               continue;
          }
          if ((opts->flags & SESSION_SCAN_SPORT) && opts->src_port != tuple->src_port)
          {
               continue;
          }
          if ((opts->flags & SESSION_SCAN_DPORT) && opts->dst_port != tuple->dst_port)
          {
               continue;
          }
          if (opts->flags & SESSION_SCAN_SIP)
          {
               if (opts->addr_family != tuple->addr_family)
               {
                    continue;
               }
               if ((opts->addr_family == AF_INET) && !ipv4_in_range(&tuple->src_addr.v4, &opts->src_addr[0].v4, &opts->src_addr[1].v4))
               {
                    continue;
               }
               if ((opts->addr_family == AF_INET6) && !ipv6_in_range(&tuple->src_addr.v6, &opts->src_addr[0].v6, &opts->src_addr[1].v6))
               {
                    continue;
               }
          }
          if (opts->flags & SESSION_SCAN_DIP)
          {
               if (opts->addr_family != tuple->addr_family)
               {
                    continue;
               }
               if ((opts->addr_family == AF_INET) && !ipv4_in_range(&tuple->dst_addr.v4, &opts->dst_addr[0].v4, &opts->dst_addr[1].v4))
               {
                    continue;
               }
               if ((opts->addr_family == AF_INET6) && !ipv6_in_range(&tuple->dst_addr.v6, &opts->dst_addr[0].v6, &opts->dst_addr[1].v6))
               {
                    continue;
               }
          }

          mached_sess_ids[mached_sess_num++] = session_get_id(sess);
          if (mached_sess_num >= array_size)
          {
               break;
          }
     }

     SESSION_LOG_DEBUG("session scan: cursor=%lu, count=%lu, mached_sess_num=%lu", opts->cursor, opts->count, mached_sess_num);
     return mached_sess_num;
}
