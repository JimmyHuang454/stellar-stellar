#ifndef _SESSION_H
#define _SESSION_H

#ifdef __cpluscplus
extern "C"
{
#endif

#include <stdint.h>

#include "list.h"
#include "tuple.h"
#include "packet.h"
#include "timeout.h"
#include "uthash.h"
#include "tcp_reassembly.h"

#define EX_DATA_MAX_COUNT 16

enum session_state
{
    SESSION_STATE_INIT = 0,
    SESSION_STATE_OPENING = 1,
    SESSION_STATE_ACTIVE = 2,
    SESSION_STATE_CLOSING = 3,
    SESSION_STATE_DISCARD = 4,
    SESSION_STATE_CLOSED = 5,
    MAX_STATE = 6,
};

enum session_type
{
    SESSION_TYPE_TCP = 0x1,
    SESSION_TYPE_UDP = 0x2,
};

enum session_dir
{
    SESSION_DIR_NONE = 0x0,
    SESSION_DIR_C2S = 0x1,
    SESSION_DIR_S2C = 0x2,
};

enum closing_reason
{
    CLOSING_BY_TIMEOUT = 0x1,
    CLOSING_BY_EVICTED = 0x2,
    CLOSING_BY_CLIENT_FIN = 0x3,
    CLOSING_BY_CLIENT_RST = 0x4,
    CLOSING_BY_SERVER_FIN = 0x5,
    CLOSING_BY_SERVER_RST = 0x6,
};

enum session_metric_index
{
    SESSION_METRIC_C2S_BYTES,
    SESSION_METRIC_S2C_BYTES,
    SESSION_METRIC_C2S_PACKETS,
    SESSION_METRIC_S2C_PACKETS,
    MAX_METRIC,
};

enum session_timestamp_index
{
    SESSION_TIMESTAMP_NEW,
    SESSION_TIMESTAMP_LAST,
    MAX_TIMESTAMP,
};

enum session_packet_index
{
    SESSION_PACKET_C2S_1ST,
    SESSION_PACKET_S2C_1ST,
    SESSION_PACKET_CURRENT,
    MAX_PACKETS,
};

enum tcp_sub_state
{
    TCP_SYN_RCVD = 1 << 0,
    TCP_SYN_ACK_RCVD = 1 << 1,

    TCP_C2S_FIN_RCVD = 1 << 2,
    TCP_S2C_FIN_RCVD = 1 << 3,

    TCP_C2S_RST_RCVD = 1 << 4,
    TCP_S2C_RST_RCVD = 1 << 5,

    TCP_C2S_UNVERIFIED_RST_RCVD = 1 << 6,
    TCP_S2C_UNVERIFIED_RST_RCVD = 1 << 7,
};

struct tcp_session
{
    struct tcp_reassembly *c2s_data_queue;
    struct tcp_reassembly *s2c_data_queue;

    uint16_t sub_state;

    uint32_t c2s_seq;
    uint32_t s2c_seq;

    uint32_t c2s_ack;
    uint32_t s2c_ack;
};

struct udp_session
{
};

struct icmp_session
{
};

struct session
{
    uint64_t id;
    uint64_t metrics[MAX_METRIC];
    uint64_t timestamps[MAX_TIMESTAMP];

    enum session_dir tuple_dir;
    enum session_dir cur_dir;
    enum session_type type;
    enum session_state state;
    enum closing_reason reason;
    int dup;

    struct tuple6 tuple;
    struct timeout timeout;  // used for timer
    struct list_head lru;    // used for lru queue
    struct list_head free;   // used for free queue
    struct list_head evicte; // used for evicte queue
    const struct packet *packets[MAX_PACKETS];

    UT_hash_handle hh; // used for hash table

    void *ex_data[EX_DATA_MAX_COUNT];
    void *user_data;

    union
    {
        struct tcp_session tcp;
        struct udp_session udp;
        struct icmp_session icmp;
    } data;
};

/******************************************************************************
 * session set/get
 ******************************************************************************/

void session_init(struct session *sess);

void session_set_id(struct session *sess, uint64_t id);
uint64_t session_get_id(const struct session *sess);

void session_set_tuple(struct session *sess, const struct tuple6 *key);
const struct tuple6 *session_get_tuple(const struct session *sess);

void session_set_tuple_dir(struct session *sess, enum session_dir dir);
enum session_dir session_get_tuple_dir(const struct session *sess);

void session_set_cur_dir(struct session *sess, enum session_dir dir);
enum session_dir session_get_cur_dir(const struct session *sess);

void session_set_state(struct session *sess, enum session_state state);
enum session_state session_get_state(const struct session *sess);

void session_set_type(struct session *sess, enum session_type type);
enum session_type session_get_type(const struct session *sess);

void session_set_dup_traffic(struct session *sess);
int session_has_dup_traffic(const struct session *sess);

void session_set_closing_reason(struct session *sess, enum closing_reason reason);
enum closing_reason session_get_closing_reason(const struct session *sess);

void session_inc_metric(struct session *sess, enum session_metric_index idx, uint64_t val);
void session_set_metric(struct session *sess, enum session_metric_index idx, uint64_t val);
uint64_t session_get_metric(const struct session *sess, enum session_metric_index idx);

void session_set_timestamp(struct session *sess, enum session_timestamp_index idx, uint64_t timestamp);
uint64_t session_get_timestamp(const struct session *sess, enum session_timestamp_index idx);

void session_set_packet(struct session *sess, enum session_packet_index idx, const struct packet *pkt);
void session_clean_packet(struct session *sess, enum session_packet_index idx);
const struct packet *session_get_packet(const struct session *sess, enum session_packet_index idx);

void session_set_user_data(struct session *sess, void *user_data);
void *session_get_user_data(const struct session *sess);

/******************************************************************************
 * to string
 ******************************************************************************/

const char *closing_reason_to_str(enum closing_reason reason);
const char *session_state_to_str(enum session_state state);
const char *session_type_to_str(enum session_type type);
const char *session_dir_to_str(enum session_dir dir);
void session_dump(struct session *sess);

/******************************************************************************
 * tcp session
 ******************************************************************************/

int tcp_sess_init(struct session *sess, struct tcp_reassembly_options *opts);
void tcp_sess_clean(struct session *sess);
void tcp_data_enqueue(struct session *sess, const struct pkt_layer *tcp_layer, uint64_t now);
void tcp_data_dequeue(struct session *sess, uint32_t len);
const char *tcp_data_peek(struct session *sess, uint32_t *len);
void tcp_data_expire(struct session *sess, uint64_t now);

/******************************************************************************
 * session ex data
 ******************************************************************************/

typedef void session_ex_free_cb(struct session *sess, uint8_t idx, void *ex_ptr, void *arg);

/*
 * the exdata prodoced by user, and comsumed by same user.
 * so, the exdata is not shared by different user.
 * otherwise, the exdata need dup by refer count, and free by refer count.
 *
 * if key exist, not allow update, return original index.
 */
uint8_t session_get_ex_new_index(const char *key, session_ex_free_cb *free_cb, void *args);
/*
 * Support update ex_data.
 *
 * if key exist: run free_cb free old value, then set new value.
 *     if not run free_cb, old value will be memory leak.
 *     if not allow update, new value will be memory leak.
 * if key not exist: set new value.
 */
void session_set_ex_data(struct session *sess, uint8_t idx, void *val);
void *session_get0_ex_data(const struct session *sess, uint8_t idx);
/*
 * after set ex_data, the owner of ex_data is session, so user should not free it directly.
 * if user want to free ex_data, should use session_free_ex_data.
 */
void session_free_ex_data(struct session *sess, uint8_t idx);
void session_free_all_ex_data(struct session *sess);

#ifdef __cpluscplus
}
#endif

#endif
