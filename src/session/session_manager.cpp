#include <stdlib.h>
#include <assert.h>

#include "stellar.h"
#include "timestamp.h"
#include "session_private.h"
#include "session_pool.h"
#include "session_table.h"
#include "session_timer.h"
#include "session_queue.h"
#include "session_manager.h"
#include "tcp_utils.h"
#include "udp_utils.h"
#include "duplicated_packet_filter.h"
#include "evicted_session_filter.h"
#include "id_generator.h"

struct session_manager
{
     struct session_pool *sess_pool;
     struct session_table *tcp_sess_table;
     struct session_table *udp_sess_table;
     struct session_timer *sess_timer;
     struct session_queue *sess_evicted_queue;

     struct duplicated_packet_filter *tcp_dup_pkt_filter;
     struct evicted_session_filter *udp_evc_sess_filter;

     struct session_manager_options opts;

     /***************************************************************
      * session manager status
      ***************************************************************/

     struct session_manager_stat stat;

     // packet filter status
     uint64_t npkts_miss_l4_proto; // fast forward

     uint64_t npkts_hit_tcp_miss_sess; // fast forward
     uint64_t npkts_hit_tcp_dupkt;     // fast forward
     uint64_t npkts_hit_tcp_discard;   // drop

     uint64_t npkts_hit_udp_evicted; // fast forward
};

enum trigger
{
     NONE = 0,

     // packet
     TCP_SYN = 1 << 0,
     TCP_SYN_ACK = 1 << 1,
     TCP_FIN = 1 << 2, // only fist fin
     TCP_RST = 1 << 3,
     TCP_DATA = 1 << 4,
     UDP_DATA = 1 << 5,

     // session timeout
     TIMEOUT = 1 << 6,

     // session table full evict
     LRU_EVICT = 1 << 7,
};

/*
 * session finite state machine
 *
 *  SESSION_STATE_INIT    -> SESSION_STATE_INIT            ( NONE )
 *  SESSION_STATE_INIT    -> SESSION_STATE_OPENING         ( TCP_SYN | TCP_SYN_ACK | UDP_DATA )
 *
 *  SESSION_STATE_OPENING -> SESSION_STATE_OPENING         ( NONE )
 *  SESSION_STATE_OPENING -> SESSION_STATE_ACTIVE          ( TCP_DATA | UDP_DATA )
 *  SESSION_STATE_OPENING -> SESSION_STATE_CLOSING         ( TCP_FIN | TCP_RST | TIMEOUT )
 *  SESSION_STATE_OPENING -> SESSION_STATE_CLOSED          ( LRU_EVICT )
 *
 *  SESSION_STATE_ACTIVE  -> SESSION_STATE_ACTIVE          ( NONE )
 *  SESSION_STATE_ACTIVE  -> SESSION_STATE_CLOSING         ( TCP_FIN | TCP_RST | TIMEOUT )
 *  SESSION_STATE_ACTIVE  -> SESSION_STATE_CLOSED          ( LRU_EVICT )
 *
 *  SESSION_STATE_CLOSING -> SESSION_STATE_CLOSING         ( NONE )
 *  SESSION_STATE_CLOSING -> SESSION_STATE_CLOSED          ( TIMEOUT | LRU_EVICT )
 */

struct session_finite_state_machine
{
     int trigger_mask;
     enum session_state next_state;
} sess_fsm[SESSION_STATE_MAX][8];

void session_finite_state_machine_init()
{
     // SESSION_STATE_INIT    -> SESSION_STATE_OPENING         ( TCP_SYN | TCP_SYN_ACK | UDP_DATA )
     // SESSION_STATE_INIT    -> SESSION_STATE_INIT            ( NONE )

     sess_fsm[SESSION_STATE_INIT][0].trigger_mask = TCP_SYN | TCP_SYN_ACK | UDP_DATA;
     sess_fsm[SESSION_STATE_INIT][0].next_state = SESSION_STATE_OPENING;

     sess_fsm[SESSION_STATE_INIT][1].trigger_mask = NONE;
     sess_fsm[SESSION_STATE_INIT][1].next_state = SESSION_STATE_INIT;

     // SESSION_STATE_OPENING -> SESSION_STATE_ACTIVE          ( TCP_DATA | UDP_DATA )
     // SESSION_STATE_OPENING -> SESSION_STATE_CLOSING         ( TCP_FIN | TCP_RST | TIMEOUT )
     // SESSION_STATE_OPENING -> SESSION_STATE_CLOSED          ( LRU_EVICT )
     // SESSION_STATE_OPENING -> SESSION_STATE_OPENING         ( NONE )

     sess_fsm[SESSION_STATE_OPENING][0].trigger_mask = TCP_DATA | UDP_DATA;
     sess_fsm[SESSION_STATE_OPENING][0].next_state = SESSION_STATE_ACTIVE;

     sess_fsm[SESSION_STATE_OPENING][1].trigger_mask = TCP_FIN | TCP_RST | TIMEOUT;
     sess_fsm[SESSION_STATE_OPENING][1].next_state = SESSION_STATE_CLOSING;

     sess_fsm[SESSION_STATE_OPENING][2].trigger_mask = LRU_EVICT;
     sess_fsm[SESSION_STATE_OPENING][2].next_state = SESSION_STATE_CLOSED;

     sess_fsm[SESSION_STATE_OPENING][3].trigger_mask = NONE;
     sess_fsm[SESSION_STATE_OPENING][3].next_state = SESSION_STATE_OPENING;

     // SESSION_STATE_ACTIVE  -> SESSION_STATE_CLOSING         ( TCP_FIN | TCP_RST | TIMEOUT )
     // SESSION_STATE_ACTIVE  -> SESSION_STATE_CLOSED          ( LRU_EVICT )
     // SESSION_STATE_ACTIVE  -> SESSION_STATE_ACTIVE          ( NONE )

     sess_fsm[SESSION_STATE_ACTIVE][0].trigger_mask = TCP_FIN | TCP_RST | TIMEOUT;
     sess_fsm[SESSION_STATE_ACTIVE][0].next_state = SESSION_STATE_CLOSING;

     sess_fsm[SESSION_STATE_ACTIVE][1].trigger_mask = LRU_EVICT;
     sess_fsm[SESSION_STATE_ACTIVE][1].next_state = SESSION_STATE_CLOSED;

     sess_fsm[SESSION_STATE_ACTIVE][2].trigger_mask = NONE;
     sess_fsm[SESSION_STATE_ACTIVE][2].next_state = SESSION_STATE_ACTIVE;

     // SESSION_STATE_CLOSING -> SESSION_STATE_CLOSED          ( TIMEOUT | LRU_EVICT )
     // SESSION_STATE_CLOSING -> SESSION_STATE_CLOSING         ( NONE )

     sess_fsm[SESSION_STATE_CLOSING][0].trigger_mask = TIMEOUT | LRU_EVICT;
     sess_fsm[SESSION_STATE_CLOSING][0].next_state = SESSION_STATE_CLOSED;

     sess_fsm[SESSION_STATE_CLOSING][1].trigger_mask = NONE;
     sess_fsm[SESSION_STATE_CLOSING][1].next_state = SESSION_STATE_CLOSING;
}

enum session_state session_finite_state_machine_run(enum session_state curr_state, enum trigger trigger)
{
     struct session_finite_state_machine *list = sess_fsm[curr_state];
     for (int i = 0; i < 8; i++)
     {
          int mask = list[i].trigger_mask;
          if (mask & trigger)
          {
               return list[i].next_state;
          }

          if (mask == NONE)
          {
               return list[i].next_state;
          }
     }

     assert(0);

     return curr_state;
}

static inline void tcp_init_timeout_cb(struct session *sess, void *arg);
static inline void tcp_handshake_timeout_cb(struct session *sess, void *arg);
static inline void tcp_data_timeout_cb(struct session *sess, void *arg);
static inline void tcp_half_closed_timeout_cb(struct session *sess, void *arg);
static inline void tcp_time_wait_timeout_cb(struct session *sess, void *arg);
static inline void udp_data_timeout_cb(struct session *sess, void *arg);

static inline int session_manager_check_options(struct session_manager_options *opts);
static inline int session_manager_update_tcp_filter(struct session_manager *mgr, struct session *sess, const struct packet *pkt, enum session_dir curr_dir);

static inline enum session_dir judge_direction_by_tuple6(const struct tuple6 *key);
static inline enum session_dir judge_direction_by_session(const struct session *sess, const struct tuple6 *key);

static inline void session_update_tcp_state(struct session *sess, const struct layer *tcp_layer, enum session_dir curr_dir);
static inline void session_update_udp_state(struct session *sess, const struct layer *udp_layer, enum session_dir curr_dir);

static inline void session_manager_update_session_state(struct session_manager *mgr, struct session *sess, enum session_state state);
static inline void session_manager_update_session_timer(struct session_manager *mgr, struct session *sess, session_expire_cb expire_cb, uint64_t timeout_sec);
static inline void session_manager_update_session_base(struct session_manager *mgr, struct session *sess, const struct tuple6 *key, enum session_dir curr_dir);
static inline void session_manager_update_session_packet(struct session_manager *mgr, struct session *sess, const struct packet *pkt, enum session_dir curr_dir);

static inline void session_manager_update_udp_to_opening(struct session_manager *mgr, struct session *sess);
static inline void session_manager_update_udp_to_active(struct session_manager *mgr, struct session *sess);
static inline void session_manager_update_udp_to_closing(struct session_manager *mgr, struct session *sess);
static inline void session_manager_update_tcp_to_opening(struct session_manager *mgr, struct session *sess, int opening_by_syn);
static inline void session_manager_update_tcp_to_active(struct session_manager *mgr, struct session *sess);
static inline void session_manager_update_tcp_to_closing(struct session_manager *mgr, struct session *sess, int enable_time_wait);

static inline void session_manager_handle_tcp_on_opening(struct session_manager *mgr, struct session *sess, enum tcp_state tcp_old_state, enum tcp_state tcp_curr_state);
static inline void session_manager_handle_tcp_on_active(struct session_manager *mgr, struct session *sess, enum tcp_state tcp_old_state, enum tcp_state tcp_curr_state);
static inline void session_manager_handle_tcp_on_closing(struct session_manager *mgr, struct session *sess, enum tcp_state tcp_old_state, enum tcp_state tcp_curr_state);

static inline struct session *session_manager_new_tcp_session(struct session_manager *mgr, const struct packet *pkt, const struct tuple6 *key);
static inline struct session *session_manager_new_udp_session(struct session_manager *mgr, const struct packet *pkt, const struct tuple6 *key);
static inline int session_manager_update_tcp_session(struct session_manager *mgr, struct session *sess, const struct packet *pkt);
static inline int session_manager_update_udp_session(struct session_manager *mgr, struct session *sess, const struct packet *pkt);

void session_manager_free_session(struct session_manager *mgr, struct session *sess);
static inline void session_manager_evicte_session(struct session_manager *mgr, struct session *sess);

/******************************************************************************
 * Private API
 ******************************************************************************/

static inline void tcp_init_timeout_cb(struct session *sess, void *arg)
{
     SESSION_LOG_DEBUG("run tcp_init_timeout_cb on session %lu", session_get_id(sess));
     struct session_manager *mgr = (struct session_manager *)arg;
     assert(mgr != NULL);

     if (session_get_closing_reason(sess) == 0)
     {
          session_set_closing_reason(sess, CLOSING_BY_TIMEOUT);
     }
     session_manager_update_tcp_to_closing(mgr, sess, 1);
}

static inline void tcp_handshake_timeout_cb(struct session *sess, void *arg)
{
     SESSION_LOG_DEBUG("run tcp_handshake_timeout_cb on session %lu", session_get_id(sess));
     struct session_manager *mgr = (struct session_manager *)arg;
     assert(mgr != NULL);

     if (session_get_closing_reason(sess) == 0)
     {
          session_set_closing_reason(sess, CLOSING_BY_TIMEOUT);
     }
     session_manager_update_tcp_to_closing(mgr, sess, 1);
}

static inline void tcp_data_timeout_cb(struct session *sess, void *arg)
{
     SESSION_LOG_DEBUG("run tcp_data_timeout_cb on session %lu", session_get_id(sess));
     struct session_manager *mgr = (struct session_manager *)arg;
     assert(mgr != NULL);

     if (session_get_closing_reason(sess) == 0)
     {
          session_set_closing_reason(sess, CLOSING_BY_TIMEOUT);
     }
     session_manager_update_tcp_to_closing(mgr, sess, 1);
}

static inline void tcp_half_closed_timeout_cb(struct session *sess, void *arg)
{
     SESSION_LOG_DEBUG("run tcp_half_closed_timeout_cb on session %lu", session_get_id(sess));
     struct session_manager *mgr = (struct session_manager *)arg;
     assert(mgr != NULL);

     if (session_get_closing_reason(sess) == 0)
     {
          session_set_closing_reason(sess, CLOSING_BY_TIMEOUT);
     }
     session_manager_update_tcp_to_closing(mgr, sess, 1);
}

static inline void tcp_time_wait_timeout_cb(struct session *sess, void *arg)
{
     SESSION_LOG_DEBUG("run tcp_time_wait_timeout_cb on session %lu", session_get_id(sess));
     struct session_manager *mgr = (struct session_manager *)arg;
     assert(mgr != NULL);

     session_manager_free_session(mgr, sess);
}

static inline void udp_data_timeout_cb(struct session *sess, void *arg)
{
     SESSION_LOG_DEBUG("run udp_data_timeout_cb on session %lu", session_get_id(sess));
     struct session_manager *mgr = (struct session_manager *)arg;
     assert(mgr != NULL);

     if (session_get_closing_reason(sess) == 0)
     {
          session_set_closing_reason(sess, CLOSING_BY_TIMEOUT);
     }
     session_manager_update_udp_to_closing(mgr, sess);
}

// return  0: success
// return -1: invalid opts
static inline int session_manager_check_options(struct session_manager_options *opts)
{
     if (opts == NULL)
     {
          SESSION_LOG_ERROR("invalid opts");
          return -1;
     }

     // max session number
     if (opts->max_tcp_session_num < 2)
     {
          SESSION_LOG_ERROR("invalid max tcp session number");
          return -1;
     }
     if (opts->max_udp_session_num < 2)
     {
          SESSION_LOG_ERROR("invalid max udp session number");
          return -1;
     }

     // session overload
     if (opts->tcp_overload_evict_old_sess != 0 && opts->tcp_overload_evict_old_sess != 1)
     {
          SESSION_LOG_ERROR("invalid tcp overload evict old session, support range: 0-1");
          return -1;
     }

     if (opts->udp_overload_evict_old_sess != 0 && opts->udp_overload_evict_old_sess != 1)
     {
          SESSION_LOG_ERROR("invalid udp overload evict old session, support range: 0-1");
          return -1;
     }

     // TCP timeout opts
     if (opts->tcp_timeout_init < 1 || opts->tcp_timeout_init > 60)
     {
          SESSION_LOG_ERROR("invalid tcp timeout init, support range: 1-60");
          return -1;
     }
     if (opts->tcp_timeout_handshake < 1 || opts->tcp_timeout_handshake > 60)
     {
          SESSION_LOG_ERROR("invalid tcp timeout handshake, support range: 1-60");
          return -1;
     }
     if (opts->tcp_timeout_data < 1 || opts->tcp_timeout_data > 15999999)
     {
          SESSION_LOG_ERROR("invalid tcp timeout data, support range: 1-15,999,999");
          return -1;
     }
     if (opts->tcp_timeout_half_closed < 1 || opts->tcp_timeout_half_closed > 604800)
     {
          SESSION_LOG_ERROR("invalid tcp timeout half closed, support range: 1-604,800");
          return -1;
     }
     if (opts->tcp_timeout_time_wait < 1 || opts->tcp_timeout_time_wait > 600)
     {
          SESSION_LOG_ERROR("invalid tcp timeout time wait, support range: 1-600");
          return -1;
     }
     if (opts->tcp_timeout_discard < 1 || opts->tcp_timeout_discard > 15999999)
     {
          SESSION_LOG_ERROR("invalid tcp timeout discard, support range: 1-15,999,999");
          return -1;
     }

     // UDP timeout opts
     if (opts->udp_timeout_data < 1 || opts->udp_timeout_data > 15999999)
     {
          SESSION_LOG_ERROR("invalid udp timeout data, support range: 1-15,999,999");
          return -1;
     }

     // duplicate packet filter opts
     if (opts->duplicated_packet_filter_enable != 0 && opts->duplicated_packet_filter_enable != 1)
     {
          SESSION_LOG_ERROR("invalid duplicate packet filter enable, support range: 0-1");
          return -1;
     }
     if (opts->duplicated_packet_filter_enable)
     {
          if (opts->duplicated_packet_filter_capacity == 0)
          {
               SESSION_LOG_ERROR("invalid duplicate packet filter capacity");
               return -1;
          }
          if (opts->duplicated_packet_filter_timeout < 1 || opts->duplicated_packet_filter_timeout > 60)
          {
               SESSION_LOG_ERROR("invalid duplicate packet filter timeout, support range: 1-60");
               return -1;
          }
          if (opts->duplicated_packet_filter_error_rate < 0 || opts->duplicated_packet_filter_error_rate > 1)
          {
               SESSION_LOG_ERROR("invalid duplicate packet filter error rate, support range: 0-1");
               return -1;
          }
     }

     // eviction filter opts
     if (opts->evicted_session_filter_enable != 0 && opts->evicted_session_filter_enable != 1)
     {
          SESSION_LOG_ERROR("invalid eviction filter enable, support range: 0-1");
          return -1;
     }
     if (opts->evicted_session_filter_enable)
     {
          if (opts->evicted_session_filter_capacity == 0)
          {
               SESSION_LOG_ERROR("invalid eviction filter capacity");
               return -1;
          }
          if (opts->evicted_session_filter_timeout < 1 || opts->evicted_session_filter_timeout > 60)
          {
               SESSION_LOG_ERROR("invalid eviction filter timeout, support range: 1-60");
               return -1;
          }
          if (opts->evicted_session_filter_error_rate < 0 || opts->evicted_session_filter_error_rate > 1)
          {
               SESSION_LOG_ERROR("invalid eviction filter error rate, support range: 0-1");
               return -1;
          }
     }

     return 0;
}

// return 1: duplicate packet
// return 0: not duplicate packet
static inline int session_manager_update_tcp_filter(struct session_manager *mgr, struct session *sess, const struct packet *pkt, enum session_dir curr_dir)
{
     if (curr_dir == SESSION_DIR_C2S)
     {
          if (session_get_c2s_packets(sess) < 3)
          {
               goto dupkt_fitler;
          }
     }
     else if (curr_dir == SESSION_DIR_S2C)
     {
          if (session_get_s2c_packets(sess) < 3)
          {
               goto dupkt_fitler;
          }
     }

     if (session_get_dup_traffic_flag(sess) == DUP_TRAFFIC_YES)
     {
          goto dupkt_fitler;
     }
     else
     {
          return 0;
     }

dupkt_fitler:
     if (duplicated_packet_filter_lookup(mgr->tcp_dup_pkt_filter, pkt, timestamp_get_sec()))
     {
          return 1;
     }
     else
     {
          duplicated_packet_filter_add(mgr->tcp_dup_pkt_filter, pkt, timestamp_get_sec());
          return 0;
     }
}

static inline enum session_dir judge_direction_by_tuple6(const struct tuple6 *key)
{
     uint16_t src_port = ntohs(key->src_port);
     uint16_t dst_port = ntohs(key->dst_port);

     // big port is client
     if (src_port > dst_port)
     {
          return SESSION_DIR_C2S;
     }

     else if (src_port < dst_port)
     {
          return SESSION_DIR_S2C;
     }
     else
     {
          // if port is equal, first packet is C2S
          return SESSION_DIR_C2S;
     }
}

static inline enum session_dir judge_direction_by_session(const struct session *sess, const struct tuple6 *key)
{
     if (tuple6_cmp(session_get0_key(sess), key) == 0)
     {
          return session_get_key_dir(sess);
     }
     else
     {
          return (session_get_key_dir(sess) == SESSION_DIR_C2S ? SESSION_DIR_S2C : SESSION_DIR_C2S);
     }
}

static inline void session_update_tcp_state(struct session *sess, const struct layer *tcp_layer, enum session_dir curr_dir)
{
     const struct tcphdr *hdr = (const struct tcphdr *)tcp_layer->hdr_ptr;
     uint64_t state = session_get_tcp_state(sess);
     if (tcp_hdr_get_syn_flag(hdr))
     {
          state |= (tcp_hdr_get_ack_flag(hdr) ? TCP_SYNACK_RECVED : TCP_SYN_RECVED);
     }
     else
     {
          if (tcp_hdr_get_ack_flag(hdr))
          {
               if (curr_dir == SESSION_DIR_C2S)
               {
                    state |= TCP_C2S_ACK_RECVED;
               }
               else if (curr_dir == SESSION_DIR_S2C)
               {
                    state |= TCP_S2C_ACK_RECVED;
               }
          }
     }
     if (tcp_hdr_get_fin_flag(hdr))
     {
          if (curr_dir == SESSION_DIR_C2S)
          {
               state |= TCP_C2S_FIN_RECVED;
          }
          else if (curr_dir == SESSION_DIR_S2C)
          {
               state |= TCP_S2C_FIN_RECVED;
          }
     }
     if (tcp_hdr_get_rst_flag(hdr))
     {
          if (curr_dir == SESSION_DIR_C2S)
          {
               state |= TCP_C2S_RST_RECVED;
          }
          else if (curr_dir == SESSION_DIR_S2C)
          {
               state |= TCP_S2C_RST_RECVED;
          }
     }
     if (tcp_layer->pld_len > 0)
     {
          if (curr_dir == SESSION_DIR_C2S)
          {
               state |= TCP_C2S_DATA_RECVED;
          }
          else if (curr_dir == SESSION_DIR_S2C)
          {
               state |= TCP_S2C_DATA_RECVED;
          }
     }

     session_set_tcp_state(sess, (enum tcp_state)state);
}

static inline void session_update_udp_state(struct session *sess, const struct layer *udp_layer, enum session_dir curr_dir)
{
     uint64_t state = session_get_udp_state(sess);
     if (curr_dir == SESSION_DIR_C2S)
     {
          state |= UDP_C2S_RECVED;
     }
     else if (curr_dir == SESSION_DIR_S2C)
     {
          state |= UDP_S2C_RECVED;
     }
     session_set_udp_state(sess, (enum udp_state)state);
}

/*
on opening update session
[*] session_init
[*] session_set_id
[*] session_set_key
[*] session_set_key_dir
[*] session_set_type
[*] session_set_new_time
[*] session_set_state

on packet update session
[*] session_inc_c2s_metrics
[*] session_inc_s2c_metrics
[*] session_set_c2s_1st_pkt
[*] session_set_s2c_1st_pkt
[*] session_set_c2s_1st_pkt_md
[*] session_set_s2c_1st_pkt_md
[*] session_set0_cur_pkt
[*] session_set_cur_dir
[*] session_set_last_time
    session_set_state
    session_set_dup_traffic_flag

on closing update session
[*] session_set_state
[*] session_set_closing_reason
*/

static inline void session_manager_update_session_state(struct session_manager *mgr, struct session *sess, enum session_state state)
{
     // session state not change
     if (session_get_state(sess) == state)
     {
          return;
     }

     enum session_type type = session_get_type(sess);
     if (type == SESSION_TYPE_TCP)
     {
          // handle old state
          switch (session_get_state(sess))
          {
          case SESSION_STATE_OPENING:
               mgr->stat.tcp_opening_sess_num--;
               break;
          case SESSION_STATE_ACTIVE:
               mgr->stat.tcp_active_sess_num--;
               break;
          case SESSION_STATE_CLOSING:
               mgr->stat.tcp_closing_sess_num--;
               break;
          case SESSION_STATE_CLOSED:
               /* void */
               break;
          default:
               break;
          }

          // handle new state
          switch (state)
          {
          case SESSION_STATE_OPENING:
               mgr->stat.tcp_opening_sess_num++;
               mgr->stat.tcp_sess_num++;
               break;
          case SESSION_STATE_ACTIVE:
               mgr->stat.tcp_active_sess_num++;
               break;
          case SESSION_STATE_CLOSING:
               mgr->stat.tcp_closing_sess_num++;
               break;
          case SESSION_STATE_CLOSED:
               mgr->stat.tcp_sess_num--;
               break;
          default:
               break;
          }
     }
     else if (type == SESSION_TYPE_UDP)
     {
          // handle old state
          switch (session_get_state(sess))
          {
          case SESSION_STATE_OPENING:
               mgr->stat.udp_opening_sess_num--;
               break;
          case SESSION_STATE_ACTIVE:
               mgr->stat.udp_active_sess_num--;
               break;
          case SESSION_STATE_CLOSING:
               mgr->stat.udp_closing_sess_num--;
               break;
          case SESSION_STATE_CLOSED:
               /* void */
               break;
          default:
               break;
          }

          // handle new state
          switch (state)
          {
          case SESSION_STATE_OPENING:
               mgr->stat.udp_opening_sess_num++;
               mgr->stat.udp_sess_num++;
               break;
          case SESSION_STATE_ACTIVE:
               mgr->stat.udp_active_sess_num++;
               break;
          case SESSION_STATE_CLOSING:
               mgr->stat.udp_closing_sess_num++;
               break;
          case SESSION_STATE_CLOSED:
               mgr->stat.udp_sess_num--;
               break;
          default:
               break;
          }
     }

     session_set_state(sess, state);
}

static inline void session_manager_update_session_timer(struct session_manager *mgr, struct session *sess, session_expire_cb expire_cb, uint64_t timeout_sec)
{
     session_timer_del_session(mgr->sess_timer, sess);
     session_set_expirecb(sess, expire_cb, mgr, timestamp_get_sec() + timeout_sec);
     session_timer_add_session(mgr->sess_timer, sess);
}

static inline void session_manager_update_session_base(struct session_manager *mgr, struct session *sess, const struct tuple6 *key, enum session_dir curr_dir)
{
     session_init(sess);
     session_set_key(sess, key);
     session_set_key_dir(sess, curr_dir);
     if (key->ip_proto == IPPROTO_UDP)
     {
          session_set_type(sess, SESSION_TYPE_UDP);
     }
     else if (key->ip_proto == IPPROTO_TCP)
     {
          session_set_type(sess, SESSION_TYPE_TCP);
     }
     session_set_new_time(sess, timestamp_get_sec());
}

static inline void session_manager_update_session_packet(struct session_manager *mgr, struct session *sess, const struct packet *pkt, enum session_dir curr_dir)
{
     uint64_t len = packet_get_len(pkt);
     if (curr_dir == SESSION_DIR_C2S)
     {
          session_inc_c2s_metrics(sess, 1, len);
          if (session_get0_c2s_1st_pkt(sess) == NULL)
          {
               session_set_c2s_1st_pkt(sess, pkt);
          }
     }
     else if (curr_dir == SESSION_DIR_S2C)
     {
          session_inc_s2c_metrics(sess, 1, len);
          if (session_get0_s2c_1st_pkt(sess) == NULL)
          {
               session_set_s2c_1st_pkt(sess, pkt);
          }
     }
     session_set0_cur_pkt(sess, pkt);
     session_set_cur_dir(sess, curr_dir);
     session_set_last_time(sess, timestamp_get_sec());
}

static inline void session_manager_update_udp_to_opening(struct session_manager *mgr, struct session *sess)
{
     session_manager_update_session_state(mgr, sess, SESSION_STATE_OPENING);
     session_manager_update_session_timer(mgr, sess, udp_data_timeout_cb, mgr->opts.udp_timeout_data);
}

static inline void session_manager_update_udp_to_active(struct session_manager *mgr, struct session *sess)
{
     session_manager_update_session_state(mgr, sess, SESSION_STATE_ACTIVE);
     session_manager_update_session_timer(mgr, sess, udp_data_timeout_cb, mgr->opts.udp_timeout_data);
}

static inline void session_manager_update_udp_to_closing(struct session_manager *mgr, struct session *sess)
{
     session_manager_update_session_state(mgr, sess, SESSION_STATE_CLOSING);
     session_timer_del_session(mgr->sess_timer, sess);
     evicted_session_filter_add(mgr->udp_evc_sess_filter, session_get0_key(sess), timestamp_get_sec());
}

static inline void session_manager_update_tcp_to_opening(struct session_manager *mgr, struct session *sess, int opening_by_syn)
{
     session_manager_update_session_state(mgr, sess, SESSION_STATE_OPENING);
     if (opening_by_syn)
     {
          session_manager_update_session_timer(mgr, sess, tcp_init_timeout_cb, mgr->opts.tcp_timeout_init);
     }
     else
     {
          session_manager_update_session_timer(mgr, sess, tcp_handshake_timeout_cb, mgr->opts.tcp_timeout_handshake);
     }
}

static inline void session_manager_update_tcp_to_active(struct session_manager *mgr, struct session *sess)
{
     session_manager_update_session_state(mgr, sess, SESSION_STATE_ACTIVE);
     session_manager_update_session_timer(mgr, sess, tcp_data_timeout_cb, mgr->opts.tcp_timeout_data);
}

static inline void session_manager_update_tcp_to_closing(struct session_manager *mgr, struct session *sess, int enable_time_wait)
{
     session_manager_update_session_state(mgr, sess, SESSION_STATE_CLOSING);
     if (enable_time_wait)
     {
          session_manager_update_session_timer(mgr, sess, tcp_time_wait_timeout_cb, mgr->opts.tcp_timeout_time_wait);
     }
     else
     {
          session_timer_del_session(mgr->sess_timer, sess);
     }
}

// opening -> opening
// opening -> active
// opening -> closing
static inline void session_manager_handle_tcp_on_opening(struct session_manager *mgr, struct session *sess, enum tcp_state tcp_old_state, enum tcp_state tcp_curr_state)
{
     uint64_t tcp_mod_state = tcp_curr_state & (~tcp_old_state);

     // opening -> closing
     if ((tcp_curr_state & TCP_C2S_FIN_RECVED) && (tcp_curr_state & TCP_S2C_FIN_RECVED))
     {
          SESSION_LOG_DEBUG("TCP FIN-FIN received, session %lu opening -> closing", session_get_id(sess));
          session_manager_update_tcp_to_closing(mgr, sess, 1);
          return;
     }
     if (tcp_mod_state & (TCP_C2S_RST_RECVED | TCP_S2C_RST_RECVED))
     {
          SESSION_LOG_DEBUG("TCP %s RST received, session %lu opening -> closing", (tcp_curr_state & TCP_C2S_RST_RECVED ? "C2S" : "S2C"), session_get_id(sess));
          session_set_closing_reason(sess, (tcp_mod_state & TCP_C2S_RST_RECVED) ? CLOSING_BY_CLIENT_RST : CLOSING_BY_SERVER_RST);
          session_manager_update_tcp_to_closing(mgr, sess, 1);
          return;
     }

     // opening -> active
     if (tcp_mod_state & (TCP_C2S_DATA_RECVED | TCP_S2C_DATA_RECVED))
     {
          SESSION_LOG_DEBUG("TCP %s DATA received, session %lu opening -> active", (tcp_curr_state & TCP_C2S_DATA_RECVED ? "C2S" : "S2C"), session_get_id(sess));
          session_manager_update_tcp_to_active(mgr, sess);
          return;
     }

     // opening -> opening
     if (tcp_mod_state & (TCP_C2S_FIN_RECVED | TCP_S2C_FIN_RECVED))
     {
          SESSION_LOG_DEBUG("TCP %s FIN received, session %lu opening -> opening", (tcp_curr_state & TCP_C2S_FIN_RECVED ? "C2S" : "S2C"), session_get_id(sess));
          // still opening, only update timeout
          session_set_closing_reason(sess, (tcp_mod_state & TCP_C2S_FIN_RECVED) ? CLOSING_BY_CLIENT_FIN : CLOSING_BY_SERVER_FIN);
          session_manager_update_session_timer(mgr, sess, tcp_half_closed_timeout_cb, mgr->opts.tcp_timeout_half_closed);
          return;
     }

     if (tcp_mod_state & (TCP_C2S_ACK_RECVED | TCP_S2C_ACK_RECVED))
     {
          SESSION_LOG_DEBUG("TCP %s ACK received, session %lu opening -> opening", (tcp_curr_state & TCP_C2S_ACK_RECVED ? "C2S" : "S2C"), session_get_id(sess));
          // still opening, only update timeout
          session_manager_update_session_timer(mgr, sess, tcp_data_timeout_cb, mgr->opts.tcp_timeout_data);
          return;
     }

     if (tcp_mod_state & TCP_SYNACK_RECVED)
     {
          SESSION_LOG_DEBUG("TCP SYNACK received, session %lu opening -> opening", session_get_id(sess));
          session_manager_update_tcp_to_opening(mgr, sess, 0);
     }

     if (tcp_mod_state == 0)
     {
          if (tcp_curr_state & TCP_SYN_RECVED)
          {
               SESSION_LOG_DEBUG("TCP SYN retransmission received, session %lu opening -> opening", session_get_id(sess));
               session_manager_update_tcp_to_opening(mgr, sess, 1);
          }

          if (tcp_curr_state & TCP_SYNACK_RECVED)
          {
               SESSION_LOG_DEBUG("TCP SYNACK retransmission received, session %lu opening -> opening", session_get_id(sess));
               session_manager_update_tcp_to_opening(mgr, sess, 0);
          }
     }
}

// active -> active
// active -> closing
static inline void session_manager_handle_tcp_on_active(struct session_manager *mgr, struct session *sess, enum tcp_state tcp_old_state, enum tcp_state tcp_curr_state)
{
     // active -> closing
     if ((tcp_curr_state & TCP_C2S_FIN_RECVED) && (tcp_curr_state & TCP_S2C_FIN_RECVED))
     {
          SESSION_LOG_DEBUG("TCP FIN-FIN received, session %lu active -> closing", session_get_id(sess));
          session_manager_update_tcp_to_closing(mgr, sess, 1);
          return;
     }
     if (tcp_curr_state & (TCP_C2S_RST_RECVED | TCP_S2C_RST_RECVED))
     {
          SESSION_LOG_DEBUG("TCP %s RST received, session %lu active -> closing", (tcp_curr_state & TCP_C2S_RST_RECVED) ? "C2S" : "S2C", session_get_id(sess));
          session_set_closing_reason(sess, (tcp_curr_state & TCP_C2S_RST_RECVED) ? CLOSING_BY_CLIENT_RST : CLOSING_BY_SERVER_RST);
          session_manager_update_tcp_to_closing(mgr, sess, 1);
          return;
     }

     // active -> active
     if (tcp_curr_state & (TCP_C2S_FIN_RECVED | TCP_S2C_FIN_RECVED))
     {
          SESSION_LOG_DEBUG("TCP %s FIN received, session %lu active -> active", (tcp_curr_state & TCP_C2S_FIN_RECVED) ? "C2S" : "S2C", session_get_id(sess));
          // still active
          session_set_closing_reason(sess, (tcp_curr_state & TCP_C2S_FIN_RECVED) ? CLOSING_BY_CLIENT_FIN : CLOSING_BY_SERVER_FIN);
          session_manager_update_session_timer(mgr, sess, tcp_half_closed_timeout_cb, mgr->opts.tcp_timeout_half_closed);
          return;
     }

     // still active
     session_manager_update_tcp_to_active(mgr, sess);
}

// closing -> closing
// closing -> closed
static inline void session_manager_handle_tcp_on_closing(struct session_manager *mgr, struct session *sess, enum tcp_state tcp_old_state, enum tcp_state tcp_curr_state)
{
     // still closing
     session_manager_update_tcp_to_closing(mgr, sess, 1);
}

static inline struct session *session_manager_new_tcp_session(struct session_manager *mgr, const struct packet *pkt, const struct tuple6 *key)
{
     const struct layer *tcp_layer = packet_get_innermost_layer(pkt, LAYER_TYPE_TCP);
     if (tcp_layer == NULL)
     {
          mgr->npkts_miss_l4_proto++;
          return NULL;
     }

     const struct tcphdr *hdr = (const struct tcphdr *)tcp_layer->hdr_ptr;
     if (!tcp_hdr_get_syn_flag(hdr))
     {
          mgr->npkts_hit_tcp_miss_sess++;
          return NULL;
     }

     if (mgr->stat.tcp_sess_num >= mgr->opts.max_tcp_session_num - RX_BURST_MAX - 1)
     {
          if (mgr->opts.tcp_overload_evict_old_sess)
          {
               struct session *evicted_sess = session_table_find_least_recently_unused_session(mgr->tcp_sess_table);
               assert(evicted_sess);
               session_manager_evicte_session(mgr, evicted_sess);
               mgr->stat.tcp_overload_evict_old_sess_num++;
          }
          else
          {
               if (mgr->stat.tcp_sess_num >= mgr->opts.max_tcp_session_num)
               {
                    mgr->stat.tcp_overload_evict_new_sess_num++;
                    return NULL;
               }
               else
               {
                    // continue;
               }
          }
     }

     struct session *sess = session_pool_pop(mgr->sess_pool);
     assert(sess);

     enum session_dir curr_dir = tcp_hdr_get_ack_flag(hdr) ? SESSION_DIR_S2C : SESSION_DIR_C2S;
     session_manager_update_session_base(mgr, sess, key, curr_dir);
     session_manager_update_session_packet(mgr, sess, pkt, curr_dir);
     session_update_tcp_state(sess, tcp_layer, curr_dir);

     char buffer[128] = {0};
     tuple6_to_str(session_get0_key(sess), buffer, sizeof(buffer));
     SESSION_LOG_DEBUG("session new: %lu %s", session_get_id(sess), buffer);
     SESSION_LOG_DEBUG("TCP %s received, session %lu init -> opening", (curr_dir == SESSION_DIR_C2S ? "SYN" : "SYNACK"), session_get_id(sess));

     session_manager_update_tcp_to_opening(mgr, sess, curr_dir == SESSION_DIR_C2S);
     session_table_add_session(mgr->tcp_sess_table, key, sess);
     duplicated_packet_filter_add(mgr->tcp_dup_pkt_filter, pkt, timestamp_get_sec());

     return sess;
}

static inline struct session *session_manager_new_udp_session(struct session_manager *mgr, const struct packet *pkt, const struct tuple6 *key)
{
     if (evicted_session_filter_lookup(mgr->udp_evc_sess_filter, key, timestamp_get_sec()))
     {
          mgr->npkts_hit_udp_evicted++;
          return NULL;
     }

     if (mgr->stat.udp_sess_num >= mgr->opts.max_udp_session_num - RX_BURST_MAX - 1)
     {
          if (mgr->opts.udp_overload_evict_old_sess)
          {
               struct session *evicted_sess = session_table_find_least_recently_unused_session(mgr->udp_sess_table);
               assert(evicted_sess);
               session_manager_evicte_session(mgr, evicted_sess);
               mgr->stat.udp_overload_evict_old_sess_num++;
          }
          else
          {
               if (mgr->stat.udp_sess_num >= mgr->opts.max_udp_session_num)
               {
                    mgr->stat.udp_overload_evict_new_sess_num++;
                    return NULL;
               }
               else
               {
                    // continue;
               }
          }
     }

     struct session *sess = session_pool_pop(mgr->sess_pool);
     assert(sess);

     enum session_dir curr_dir = judge_direction_by_tuple6(key);
     session_manager_update_session_base(mgr, sess, key, curr_dir);
     session_manager_update_session_packet(mgr, sess, pkt, curr_dir);
     session_update_udp_state(sess, NULL, curr_dir);
     session_manager_update_udp_to_opening(mgr, sess);
     session_table_add_session(mgr->udp_sess_table, key, sess);

     char buffer[128] = {0};
     tuple6_to_str(session_get0_key(sess), buffer, sizeof(buffer));
     SESSION_LOG_DEBUG("session new: %lu %s", session_get_id(sess), buffer);
     SESSION_LOG_DEBUG("UDP %s first packet received, session %lu init -> opening", (curr_dir == SESSION_DIR_C2S ? "C2S" : "S2C"), session_get_id(sess));

     return sess;
}

static inline int session_manager_update_tcp_session(struct session_manager *mgr, struct session *sess, const struct packet *pkt)
{
     struct tuple6 key;
     memset(&key, 0, sizeof(struct tuple6));
     if (packet_get_innermost_tuple6(pkt, &key) == -1)
     {
          mgr->npkts_miss_l4_proto++;
          return -1;
     }

     const struct layer *tcp_layer = packet_get_innermost_layer(pkt, LAYER_TYPE_TCP);
     if (tcp_layer == NULL)
     {
          mgr->npkts_miss_l4_proto++;
          return -1;
     }

     enum session_dir curr_dir = judge_direction_by_session(sess, &key);
     if (session_manager_update_tcp_filter(mgr, sess, pkt, curr_dir))
     {
          mgr->npkts_hit_tcp_dupkt++;
          session_set_dup_traffic_flag(sess, DUP_TRAFFIC_YES);
          return -1;
     }

     enum session_state sess_state = session_get_state(sess);
     enum tcp_state tcp_old_state = session_get_tcp_state(sess);
     session_manager_update_session_packet(mgr, sess, pkt, curr_dir);
     session_update_tcp_state(sess, tcp_layer, curr_dir);
     enum tcp_state tcp_curr_state = session_get_tcp_state(sess);

     switch (sess_state)
     {
     case SESSION_STATE_INIT:
          assert(0);
          break;
     case SESSION_STATE_OPENING:
          session_manager_handle_tcp_on_opening(mgr, sess, tcp_old_state, tcp_curr_state);
          break;
     case SESSION_STATE_ACTIVE:
          session_manager_handle_tcp_on_active(mgr, sess, tcp_old_state, tcp_curr_state);
          break;
     case SESSION_STATE_CLOSING:
          session_manager_handle_tcp_on_closing(mgr, sess, tcp_old_state, tcp_curr_state);
          break;
     case SESSION_STATE_CLOSED:
          assert(0);
          break;
     default:
          break;
     }

     return 0;
}

static inline int session_manager_update_udp_session(struct session_manager *mgr, struct session *sess, const struct packet *pkt)
{
     struct tuple6 key;
     memset(&key, 0, sizeof(struct tuple6));
     if (packet_get_innermost_tuple6(pkt, &key) == -1)
     {
          return -1;
     }

     enum session_dir curr_dir = judge_direction_by_session(sess, &key);
     session_manager_update_session_packet(mgr, sess, pkt, curr_dir);
     session_update_udp_state(sess, NULL, curr_dir);
     enum session_state sess_state = session_get_state(sess);

     switch (sess_state)
     {
     case SESSION_STATE_INIT:
          assert(0);
          break;
     case SESSION_STATE_OPENING:
          session_manager_update_udp_to_active(mgr, sess);
          break;
     case SESSION_STATE_ACTIVE:
          session_manager_update_udp_to_active(mgr, sess);
          break;
     case SESSION_STATE_CLOSING:
          assert(0);
          break;
     case SESSION_STATE_CLOSED:
          assert(0);
          break;
     default:
          break;
     }

     return 0;
}

static inline void session_manager_evicte_session(struct session_manager *mgr, struct session *sess)
{
     session_set_closing_reason(sess, CLOSING_BY_EVICTED);
     session_manager_update_session_state(mgr, sess, SESSION_STATE_CLOSING);
     session_queue_push(mgr->sess_evicted_queue, sess);
     session_timer_del_session(mgr->sess_timer, sess);

     if (session_get_type(sess) == SESSION_TYPE_UDP)
     {
          evicted_session_filter_add(mgr->udp_evc_sess_filter, session_get0_key(sess), timestamp_get_sec());
     }
}

/******************************************************************************
 * Public API
 ******************************************************************************/

struct session_manager *session_manager_new(struct session_manager_options *opts)
{
     if (session_manager_check_options(opts))
     {
          return NULL;
     }

     struct session_manager *mgr = (struct session_manager *)calloc(1, sizeof(struct session_manager));
     if (mgr == NULL)
     {
          return NULL;
     }

     memcpy(&mgr->opts, opts, sizeof(struct session_manager_options));
     struct duplicated_packet_filter_options dup_pkt_opts = {
         .enable = mgr->opts.duplicated_packet_filter_enable,
         .capacity = mgr->opts.duplicated_packet_filter_capacity,
         .timeout_sec = mgr->opts.duplicated_packet_filter_timeout,
         .error_rate = mgr->opts.duplicated_packet_filter_error_rate,
     };
     struct evicted_session_filter_options evc_sess_opts = {
         .enable = mgr->opts.evicted_session_filter_enable,
         .capacity = mgr->opts.evicted_session_filter_capacity,
         .timeout_sec = mgr->opts.evicted_session_filter_timeout,
         .error_rate = mgr->opts.evicted_session_filter_error_rate,
     };

     mgr->sess_pool = session_pool_new(mgr->opts.max_tcp_session_num + mgr->opts.max_udp_session_num);
     if (mgr->sess_pool == NULL)
     {
          goto error;
     }

     mgr->tcp_sess_table = session_table_new();
     if (mgr->tcp_sess_table == NULL)
     {
          goto error;
     }

     mgr->udp_sess_table = session_table_new();
     if (mgr->udp_sess_table == NULL)
     {
          goto error;
     }

     mgr->sess_timer = session_timer_new();
     if (mgr->sess_timer == NULL)
     {
          goto error;
     }

     mgr->sess_evicted_queue = session_queue_new();
     if (mgr->sess_evicted_queue == NULL)
     {
          goto error;
     }

     mgr->tcp_dup_pkt_filter = duplicated_packet_filter_new(&dup_pkt_opts, timestamp_get_sec());
     if (mgr->tcp_dup_pkt_filter == NULL)
     {
          goto error;
     }

     mgr->udp_evc_sess_filter = evicted_session_filter_new(&evc_sess_opts, timestamp_get_sec());
     if (mgr->udp_evc_sess_filter == NULL)
     {
          goto error;
     }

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
          // move all evicted session to closed queue
          while (mgr->sess_evicted_queue && (sess = session_manager_get_evicted_session(mgr)))
          {
               session_manager_free_session(mgr, sess);
          }

          // free all udp session which is not in closed state
          while (mgr->udp_sess_table && (sess = session_table_find_least_recently_unused_session(mgr->udp_sess_table)))
          {
               session_manager_free_session(mgr, sess);
          }

          // free all tcp session which is not in closed state
          while (mgr->tcp_sess_table && (sess = session_table_find_least_recently_unused_session(mgr->tcp_sess_table)))
          {
               session_manager_free_session(mgr, sess);
          }

          evicted_session_filter_free(mgr->udp_evc_sess_filter);
          duplicated_packet_filter_free(mgr->tcp_dup_pkt_filter);
          session_queue_free(mgr->sess_evicted_queue);
          session_timer_free(mgr->sess_timer);
          session_table_free(mgr->udp_sess_table);
          session_table_free(mgr->tcp_sess_table);
          session_pool_free(mgr->sess_pool);
          free(mgr);
          mgr = NULL;
     }
}

// only use the packet six-tuple to find the session, not update it
struct session *session_manager_lookup_session(struct session_manager *mgr, const struct packet *pkt)
{
     struct tuple6 key;
     memset(&key, 0, sizeof(struct tuple6));
     if (packet_get_innermost_tuple6(pkt, &key))
     {
          return NULL;
     }

     if (key.ip_proto == IPPROTO_UDP)
     {
          return session_table_find_session(mgr->udp_sess_table, &key);
     }
     else if (key.ip_proto == IPPROTO_TCP)
     {
          return session_table_find_session(mgr->tcp_sess_table, &key);
     }
     else
     {
          return NULL;
     }
}

/*
 * return NULL following case:
 *      1.Not TCP or UDP
 *      2.UDP eviction packet
 *      3.UDP overloading and config to bypass new session
 *      4.TCP no SYN flag
 *      5.UDP overloading and config to bypass new session
 */
struct session *session_manager_new_session(struct session_manager *mgr, const struct packet *pkt)
{
     struct tuple6 key;
     memset(&key, 0, sizeof(struct tuple6));
     if (packet_get_innermost_tuple6(pkt, &key))
     {
          mgr->npkts_miss_l4_proto++;
          return NULL;
     }

     if (key.ip_proto == IPPROTO_UDP)
     {
          return session_manager_new_udp_session(mgr, pkt, &key);
     }
     else if (key.ip_proto == IPPROTO_TCP)
     {
          return session_manager_new_tcp_session(mgr, pkt, &key);
     }
     else
     {
          return NULL;
     }
}

void session_manager_free_session(struct session_manager *mgr, struct session *sess)
{
     if (sess)
     {
          SESSION_LOG_DEBUG("%s, session %lu closing -> closed", session_closing_reason_to_str(session_get_closing_reason(sess)), session_get_id(sess));

          session_manager_update_session_state(mgr, sess, SESSION_STATE_CLOSED);
          session_timer_del_session(mgr->sess_timer, sess);

          if (session_get_type(sess) == SESSION_TYPE_TCP)
          {
               session_table_del_session(mgr->tcp_sess_table, session_get0_key(sess));
          }
          if (session_get_type(sess) == SESSION_TYPE_UDP)
          {
               session_table_del_session(mgr->udp_sess_table, session_get0_key(sess));
          }
          session_set0_cur_pkt(sess, NULL);
          session_set_cur_dir(sess, SESSION_DIR_NONE);
          session_free(sess);
          session_pool_push(mgr->sess_pool, sess);
          sess = NULL;
     }
}

/*
 * return NULL following case:
 *      1.Not TCP or UDP
 *      2.TCP duplicate packet
 */
int session_manager_update_session(struct session_manager *mgr, struct session *sess, const struct packet *pkt)
{
     if (session_get_type(sess) == SESSION_TYPE_TCP)
     {
          return session_manager_update_tcp_session(mgr, sess, pkt);
     }
     else if (session_get_type(sess) == SESSION_TYPE_UDP)
     {
          return session_manager_update_udp_session(mgr, sess, pkt);
     }
     else
     {
          return -1;
     }
}

// return session need free by session_manager_free_session()
struct session *session_manager_get_expired_session(struct session_manager *mgr)
{
     struct session *sess = session_timer_expire_session(mgr->sess_timer, timestamp_get_sec());
     if (sess)
     {
          session_run_expirecb(sess);
          if (session_get_state(sess) == SESSION_STATE_CLOSING)
          {
               return sess;
          }
     }

     return NULL;
}

// return session need free by session_manager_free_session()
struct session *session_manager_get_evicted_session(struct session_manager *mgr)
{
     return session_queue_pop(mgr->sess_evicted_queue);
}

uint64_t session_manager_get_expire_interval(struct session_manager *mgr)
{
     return session_timer_next_expire_interval(mgr->sess_timer);
}

void session_manager_print_stat(struct session_manager *mgr)
{
     printf("session manager status:\n");

     printf("tcp session number    : %lu\n", mgr->stat.tcp_sess_num);
     printf("    opening number    : %lu\n", mgr->stat.tcp_opening_sess_num);
     printf("    active number     : %lu\n", mgr->stat.tcp_active_sess_num);
     printf("    closing number    : %lu\n", mgr->stat.tcp_closing_sess_num);
     printf("udp session number    : %lu\n", mgr->stat.udp_sess_num);
     printf("    opening number    : %lu\n", mgr->stat.udp_opening_sess_num);
     printf("    active number     : %lu\n", mgr->stat.udp_active_sess_num);
     printf("    closing number    : %lu\n", mgr->stat.udp_closing_sess_num);
     printf("tcp overload evict    : \n");
     printf("    old session number: %lu\n", mgr->stat.tcp_overload_evict_old_sess_num);
     printf("    new session number: %lu\n", mgr->stat.tcp_overload_evict_new_sess_num);
     printf("udp overload evict    : \n");
     printf("    old session number: %lu\n", mgr->stat.udp_overload_evict_old_sess_num);
     printf("    new session number: %lu\n", mgr->stat.udp_overload_evict_new_sess_num);

     printf("packet status:\n");
     printf("    miss l4 proto     : %lu  (bypass)\n", mgr->npkts_miss_l4_proto);

     printf("    hit tcp miss sess : %lu  (bypass)\n", mgr->npkts_hit_tcp_miss_sess);
     printf("    hit tcp dupkt     : %lu  (bypass)\n", mgr->npkts_hit_tcp_dupkt);
     printf("    hit tcp discard   : %lu  (drop)\n", mgr->npkts_hit_tcp_discard);

     printf("    hit udp evicted   : %lu  (bypass)\n", mgr->npkts_hit_udp_evicted);
}

struct session_manager_stat *session_manager_get_stat(struct session_manager *mgr)
{
     return &mgr->stat;
}
