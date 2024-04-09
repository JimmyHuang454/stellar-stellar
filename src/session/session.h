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
#include "session_manager.h"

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
    SESSION_DIR_NONE = -1,
    SESSION_DIR_C2S = 0,
    SESSION_DIR_S2C = 1,
    MAX_DIR = 2,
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

enum session_stat
{
    // raw packet
    STAT_RAW_PKTS_RX,
    STAT_RAW_BYTES_RX,

    STAT_RAW_PKTS_TX,
    STAT_RAW_BYTES_TX,

    STAT_RAW_PKTS_DROP,
    STAT_RAW_BYTES_DROP,

    // control packet
    STAT_CTRL_PKTS_RX,  // TODO
    STAT_CTRL_BYTES_RX, // TODO

    STAT_CTRL_PKTS_TX,
    STAT_CTRL_BYTES_TX,

    STAT_CTRL_PKTS_DROP,
    STAT_CTRL_BYTES_DROP,

    // TCP segment
    STAT_TCP_SEGS_RX,
    STAT_TCP_PLDS_RX,

    STAT_TCP_SEGS_EXPIRED,
    STAT_TCP_PLDS_EXPIRED,

    STAT_TCP_SEGS_OVERLAP,
    STAT_TCP_PLDS_OVERLAP,

    STAT_TCP_SEGS_NOSPACE,
    STAT_TCP_PLDS_NOSPACE,

    STAT_TCP_SEGS_INORDER,
    STAT_TCP_PLDS_INORDER,

    STAT_TCP_SEGS_REORDERED,
    STAT_TCP_PLDS_REORDERED,

    STAT_TCP_SEGS_BUFFERED,
    STAT_TCP_PLDS_BUFFERED,

    STAT_TCP_SEGS_RELEASED,
    STAT_TCP_PLDS_RELEASED,

    MAX_STAT,
};

enum session_timestamp
{
    SESSION_TIMESTAMP_NEW,
    SESSION_TIMESTAMP_LAST,
    MAX_TIMESTAMP,
};

enum session_packet
{
    SESSION_PACKET_C2S_1ST,
    SESSION_PACKET_S2C_1ST,
    SESSION_PACKET_CURRENT,
    MAX_PACKETS,
};

struct tcp_half
{
    struct tcp_reassembly *assembler;
    struct tcp_segment in_order;

    uint32_t seq;
    uint32_t ack;
    uint8_t flags;
};

struct session
{
    uint64_t id;
    uint64_t stats[MAX_DIR][MAX_STAT];
    uint64_t timestamps[MAX_TIMESTAMP];

    enum session_dir tuple_dir;
    enum session_dir cur_dir;
    enum session_type type;
    enum session_state state;
    enum closing_reason reason;
    int dup;

    struct tuple6 tuple;
    struct timeout timeout;                  // used for timer
    struct list_head lru;                    // used for lru queue
    struct list_head free;                   // used for free queue
    struct list_head evicte;                 // used for evicte queue
    const struct packet *first_pkt[MAX_DIR]; // per direction
    const struct packet *curr_pkt;

    UT_hash_handle hh; // used for hash table

    void *ex_data[EX_DATA_MAX_COUNT];
    void *user_data;

    struct tcp_half tcp_halfs[MAX_DIR];
    struct session_manager_stat *mgr_stat;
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

void session_set_current_dir(struct session *sess, enum session_dir dir);
enum session_dir session_get_current_dir(const struct session *sess);

void session_set_state(struct session *sess, enum session_state state);
enum session_state session_get_state(const struct session *sess);

void session_set_type(struct session *sess, enum session_type type);
enum session_type session_get_type(const struct session *sess);

void session_set_dup_traffic(struct session *sess);
int session_has_dup_traffic(const struct session *sess);

void session_set_closing_reason(struct session *sess, enum closing_reason reason);
enum closing_reason session_get_closing_reason(const struct session *sess);

void session_inc_stat(struct session *sess, enum session_dir dir, enum session_stat stat, uint64_t val);
uint64_t session_get_stat(const struct session *sess, enum session_dir dir, enum session_stat stat);

void session_set_timestamp(struct session *sess, enum session_timestamp idx, uint64_t timestamp);
uint64_t session_get_timestamp(const struct session *sess, enum session_timestamp idx);

void session_set_1st_packet(struct session *sess, enum session_dir dir, const struct packet *pkt);
const struct packet *session_get_1st_packet(const struct session *sess, enum session_dir dir);

void session_set_current_packet(struct session *sess, const struct packet *pkt);
const struct packet *session_get_current_packet(const struct session *sess);

void session_set_user_data(struct session *sess, void *user_data);
void *session_get_user_data(const struct session *sess);

struct tcp_segment *session_get_tcp_segment(struct session *sess);
void session_free_tcp_segment(struct session *sess, struct tcp_segment *seg);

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

/******************************************************************************
 * to string
 ******************************************************************************/

const char *closing_reason_to_str(enum closing_reason reason);
const char *session_state_to_str(enum session_state state);
const char *session_type_to_str(enum session_type type);
const char *session_dir_to_str(enum session_dir dir);
void session_dump(struct session *sess);

#ifdef __cpluscplus
}
#endif

#endif
