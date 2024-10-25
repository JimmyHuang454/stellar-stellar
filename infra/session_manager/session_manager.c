#include <assert.h>
#include <stdlib.h>

#include "stellar/packet.h"
#include "stellar/session.h"

#include "utils_internal.h"
#include "session_internal.h"
#include "session_manager_runtime.h"

#define MAX_CLEANED_SESS 1024
#define SESSION_MANAGER_MODULE_NAME "session_manager_module"

#pragma GCC diagnostic ignored "-Wunused-parameter"
#pragma GCC diagnostic ignored "-Wunused-function"

struct session_manager_schema
{
    struct exdata_schema *exdata;
    struct mq_schema *mq;

    int pkt_exdata_idx;

    int topic_id_tcp;
    int topic_id_udp;
    int topic_id_ctrl_pkt;
    int topic_id_tcp_stream;
};

struct session_manager
{
    struct session_manager_config *cfg;
    struct session_manager_schema *schema;
    struct session_manager_runtime *runtime[MAX_THREAD_NUM];
    struct stellar_module_manager *mod_mgr;
};

/******************************************************************************
 * callback
 ******************************************************************************/

static void on_session_message_dispatch(int topic_id, void *msg, on_msg_cb_func *cb, void *cb_args, void *dispatch_args)
{
    struct session *sess = (struct session *)msg;
    struct packet *pkt = (struct packet *)session_get0_current_packet(sess);
    enum session_state state = session_get_current_state(sess);

    ((on_session_message_callback *)(void *)cb)(sess, state, pkt, cb_args);
}

static void on_tcp_payload_message_dispatch(int topic_id, void *msg, on_msg_cb_func *cb, void *cb_args, void *dispatch_args)
{
    struct tcp_segment *seg = (struct tcp_segment *)msg;
    struct session *sess = (struct session *)seg->user_data;
    enum session_state state = session_get_current_state(sess);

    ((on_tcp_payload_callback *)(void *)cb)(sess, state, seg->data, seg->len, cb_args);
}

static void on_tcp_payload_message_free(void *msg, void *args)
{
    struct tcp_segment *seg = (struct tcp_segment *)msg;
    struct session *sess = (struct session *)seg->user_data;

    session_free_tcp_segment(sess, seg);
}

static void on_session_message_free(void *msg, void *args)
{
    struct session *sess = (struct session *)msg;

    if (session_get_current_state(sess) == SESSION_STATE_CLOSED)
    {
        struct session_manager *sess_mgr = (struct session_manager *)args;
        int thread_id = stellar_module_manager_get_thread_id(sess_mgr->mod_mgr);
        struct session_manager_runtime *sess_mgr_rt = sess_mgr->runtime[thread_id];

        char buffer[4096] = {0};
        session_to_str(sess, 0, buffer, sizeof(buffer));
        SESSION_MANAGER_LOG_INFO("session free: %s", buffer);

        struct exdata_runtime *exdata_rt = (struct exdata_runtime *)session_get_user_data(sess);
        exdata_runtime_free(exdata_rt);
        session_manager_runtime_free_session(sess_mgr_rt, sess);
    }
}

static void on_packet_forward(struct packet *pkt, enum packet_stage stage, void *args)
{
    struct session_manager *sess_mgr = (struct session_manager *)args;
    int thread_id = stellar_module_manager_get_thread_id(sess_mgr->mod_mgr);
    struct mq_runtime *mq_rt = stellar_module_manager_get_mq_runtime(sess_mgr->mod_mgr);
    struct session_manager_runtime *sess_mgr_rt = sess_mgr->runtime[thread_id];

    /*
     * We use the system's real time instead of monotonic time for the following reasons:
     *     -> Session creation/closure times require real time (e.g., for logging session activities).
     *     -> Session ID generation relies on real time        (e.g., for reverse calculating session creation time from the session ID).
     *
     * Note: Modifying the system time will affect the timing wheel, impacting session expiration, and TCP reassembly expiration.
     * Suggestion: After modifying the system time, restart the service to ensure consistent timing.
     */
    uint64_t now_ms = clock_get_real_time_ms();

    struct tuple6 key;
    struct tcp_segment *seg = NULL;
    struct session *sess = session_manager_runtime_lookup_session_by_packet(sess_mgr_rt, pkt);
    if (sess == NULL)
    {
        if (packet_is_ctrl(pkt))
        {
            goto fast_path;
        }

        sess = session_manager_runtime_new_session(sess_mgr_rt, pkt, now_ms);
        if (sess == NULL)
        {
            goto fast_path;
        }
        else
        {
            session_set_user_data(sess, exdata_runtime_new(sess_mgr->schema->exdata));
            goto slow_path;
        }
    }
    else
    {
        if (packet_is_ctrl(pkt))
        {
            goto ctrl_path;
        }

        if (session_manager_runtime_update_session(sess_mgr_rt, sess, pkt, now_ms) == -1)
        {
            goto fast_path;
        }
        else
        {
            goto slow_path;
        }
    }

ctrl_path:
    session_set_current_packet(sess, pkt);
    packet_get_innermost_tuple6(pkt, &key);
    if (tuple6_cmp(session_get_tuple6(sess), &key) == 0)
    {
        session_set_flow_type(sess, FLOW_TYPE_C2S);
    }
    else
    {
        session_set_flow_type(sess, FLOW_TYPE_S2C);
    }
    packet_set_exdata(pkt, sess_mgr->schema->pkt_exdata_idx, sess);
    mq_runtime_publish_message(mq_rt, sess_mgr->schema->topic_id_ctrl_pkt, sess);
    return;

slow_path:
    if (session_get_type(sess) == SESSION_TYPE_TCP)
    {
        mq_runtime_publish_message(mq_rt, sess_mgr->schema->topic_id_tcp, sess);
        while ((seg = session_get_tcp_segment(sess)))
        {
            mq_runtime_publish_message(mq_rt, sess_mgr->schema->topic_id_tcp_stream, seg);
        }
    }
    else
    {
        mq_runtime_publish_message(mq_rt, sess_mgr->schema->topic_id_udp, sess);
    }
    packet_set_exdata(pkt, sess_mgr->schema->pkt_exdata_idx, sess);
    return;

fast_path:
    packet_set_exdata(pkt, sess_mgr->schema->pkt_exdata_idx, NULL);
    return;
}

static void on_packet_output(struct packet *pkt, enum packet_stage stage, void *args)
{
    struct session_manager *sess_mgr = (struct session_manager *)args;
    int thread_id = stellar_module_manager_get_thread_id(sess_mgr->mod_mgr);
    struct session_manager_runtime *sess_mgr_rt = sess_mgr->runtime[thread_id];

    struct session *sess = (struct session *)packet_get_exdata(pkt, sess_mgr->schema->pkt_exdata_idx);
    if (sess)
    {
        struct tuple6 key;
        enum flow_type flow = FLOW_TYPE_NONE;
        packet_get_innermost_tuple6(pkt, &key);
        if (tuple6_cmp(session_get_tuple6(sess), &key) == 0)
        {
            flow = FLOW_TYPE_C2S;
        }
        else
        {
            flow = FLOW_TYPE_S2C;
        }

        int is_ctrl = packet_is_ctrl(pkt);
        uint16_t len = packet_get_raw_len(pkt);
        switch (packet_get_action(pkt))
        {
        case PACKET_ACTION_DROP:
            session_inc_stat(sess, flow, (is_ctrl ? STAT_CONTROL_PACKETS_DROPPED : STAT_RAW_PACKETS_DROPPED), 1);
            session_inc_stat(sess, flow, (is_ctrl ? STAT_CONTROL_BYTES_DROPPED : STAT_RAW_BYTES_DROPPED), len);
            break;
        case PACKET_ACTION_FORWARD:
            session_inc_stat(sess, flow, (is_ctrl ? STAT_CONTROL_PACKETS_TRANSMITTED : STAT_RAW_PACKETS_TRANSMITTED), 1);
            session_inc_stat(sess, flow, (is_ctrl ? STAT_CONTROL_BYTES_TRANSMITTED : STAT_RAW_BYTES_TRANSMITTED), len);
            break;
        default:
            assert(0);
            break;
        }

        session_set_current_packet(sess, NULL);
        session_set_flow_type(sess, FLOW_TYPE_NONE);
    }

    if (packet_get_origin(pkt) == NULL)
    {
        session_manager_runtime_record_duplicated_packet(sess_mgr_rt, pkt);
    }
}

static void publish_session_closed_message_batch(struct session_manager *sess_mgr, uint16_t thread_id, uint64_t now_ms)
{
    struct session *sess = NULL;
    struct session *cleaned[MAX_CLEANED_SESS] = {NULL};
    struct session_manager_runtime *sess_mgr_rt = sess_mgr->runtime[thread_id];
    struct mq_runtime *mq_rt = stellar_module_manager_get_mq_runtime(sess_mgr->mod_mgr);

    uint64_t used = session_manager_runtime_clean_session(sess_mgr_rt, now_ms, cleaned, MAX_CLEANED_SESS);
    for (uint64_t i = 0; i < used; i++)
    {
        sess = cleaned[i];
        assert(session_get_current_state(sess) == SESSION_STATE_CLOSED);
        session_set_current_packet(sess, NULL);
        session_set_flow_type(sess, FLOW_TYPE_NONE);

        if (session_get_type(sess) == SESSION_TYPE_TCP)
        {
            mq_runtime_publish_message(mq_rt, sess_mgr->schema->topic_id_tcp_stream, &sess->empty_seg);
            mq_runtime_publish_message(mq_rt, sess_mgr->schema->topic_id_ctrl_pkt, sess);
            mq_runtime_publish_message(mq_rt, sess_mgr->schema->topic_id_tcp, sess);
        }
        else
        {
            mq_runtime_publish_message(mq_rt, sess_mgr->schema->topic_id_ctrl_pkt, sess);
            mq_runtime_publish_message(mq_rt, sess_mgr->schema->topic_id_udp, sess);
        }
    }
}

static void on_polling(struct stellar_module_manager *mod_mgr, void *args)
{
    uint64_t now_ms = clock_get_real_time_ms();
    struct session_manager *sess_mgr = (struct session_manager *)args;
    int thread_id = stellar_module_manager_get_thread_id(mod_mgr);

    publish_session_closed_message_batch(sess_mgr, thread_id, now_ms);
    // TODO
    // ouput stat to fs4
}

/******************************************************************************
 * session manager schema
 ******************************************************************************/

void session_manager_schema_free(struct session_manager_schema *sess_mgr_schema)
{
    if (sess_mgr_schema)
    {
        if (sess_mgr_schema->mq)
        {
            mq_schema_destroy_topic(sess_mgr_schema->mq, sess_mgr_schema->topic_id_tcp);
            mq_schema_destroy_topic(sess_mgr_schema->mq, sess_mgr_schema->topic_id_udp);
            mq_schema_destroy_topic(sess_mgr_schema->mq, sess_mgr_schema->topic_id_ctrl_pkt);
            mq_schema_destroy_topic(sess_mgr_schema->mq, sess_mgr_schema->topic_id_tcp_stream);
        }
        exdata_schema_free(sess_mgr_schema->exdata);

        free(sess_mgr_schema);
        sess_mgr_schema = NULL;
    }
}

struct session_manager_schema *session_manager_schema_new(struct packet_manager *pkt_mgr, struct mq_schema *mq, void *sess_mgr)
{
    if (packet_manager_subscribe(pkt_mgr, PACKET_STAGE_FORWARD, on_packet_forward, sess_mgr))
    {
        SESSION_MANAGER_LOG_ERROR("failed to subscribe PACKET_STAGE_FORWARD");
        return NULL;
    }
    if (packet_manager_subscribe(pkt_mgr, PACKET_STAGE_OUTPUT, on_packet_output, sess_mgr))
    {
        SESSION_MANAGER_LOG_ERROR("failed to subscribe PACKET_STAGE_OUTPUT");
        return NULL;
    }

    struct session_manager_schema *sess_mgr_schema = calloc(1, sizeof(struct session_manager_schema));
    if (sess_mgr_schema == NULL)
    {
        SESSION_MANAGER_LOG_ERROR("failed to allocate memory for session_manager_schema");
        return NULL;
    }

    sess_mgr_schema->exdata = exdata_schema_new();
    if (sess_mgr_schema->exdata == NULL)
    {
        SESSION_MANAGER_LOG_ERROR("failed to create exdata_schema");
        goto error_out;
    }

    sess_mgr_schema->mq = mq;
    sess_mgr_schema->pkt_exdata_idx = packet_manager_new_packet_exdata_index(pkt_mgr, "session_manager", NULL, NULL);
    if (sess_mgr_schema->pkt_exdata_idx == -1)
    {
        SESSION_MANAGER_LOG_ERROR("failed to create packet exdata index");
        goto error_out;
    }

    /*
     * Publish session closed messages to multiple topics.
     * Each topic has its own session message free callback.
     * To prevent the same session from being freeed multiple times,
     * only TCP/UDP topics register session message free callbacks,
     * and other topics do not register session message callbacks;
     *
     * Restriction: MQ ensures that the session message free order is consistent with the publishing order
     */
    sess_mgr_schema->topic_id_tcp = mq_schema_create_topic(sess_mgr_schema->mq, "SESSIOM_MANAGER_TOPIC_TCP", &on_session_message_dispatch, NULL, &on_session_message_free, sess_mgr);
    if (sess_mgr_schema->topic_id_tcp == -1)
    {
        SESSION_MANAGER_LOG_ERROR("failed to create topic SESSIOM_MANAGER_TOPIC_FREE");
        goto error_out;
    }
    sess_mgr_schema->topic_id_udp = mq_schema_create_topic(sess_mgr_schema->mq, "SESSIOM_MANAGER_TOPIC_UDP", &on_session_message_dispatch, NULL, &on_session_message_free, sess_mgr);
    if (sess_mgr_schema->topic_id_udp == -1)
    {
        SESSION_MANAGER_LOG_ERROR("failed to create topic SESSIOM_MANAGER_TOPIC_UDP");
        goto error_out;
    }
    sess_mgr_schema->topic_id_ctrl_pkt = mq_schema_create_topic(sess_mgr_schema->mq, "SESSIOM_MANAGER_TOPIC_CTRL_PKT", &on_session_message_dispatch, NULL, NULL, NULL);
    if (sess_mgr_schema->topic_id_ctrl_pkt == -1)
    {
        SESSION_MANAGER_LOG_ERROR("failed to create topic SESSIOM_MANAGER_TOPIC_CTRL_PKT");
        goto error_out;
    }
    sess_mgr_schema->topic_id_tcp_stream = mq_schema_create_topic(sess_mgr_schema->mq, "SESSIOM_MANAGER_TOPIC_TCP_STREAM", &on_tcp_payload_message_dispatch, NULL, &on_tcp_payload_message_free, sess_mgr);
    if (sess_mgr_schema->topic_id_tcp_stream == -1)
    {
        SESSION_MANAGER_LOG_ERROR("failed to create topic SESSIOM_MANAGER_TOPIC_TCP_STREAM");
        goto error_out;
    }

    return sess_mgr_schema;

error_out:
    session_manager_schema_free(sess_mgr_schema);
    return NULL;
}

/******************************************************************************
 * session manager
 ******************************************************************************/

void session_manager_free(struct session_manager *sess_mgr)
{
    if (sess_mgr)
    {
        session_manager_schema_free(sess_mgr->schema);
        session_manager_config_free(sess_mgr->cfg);
        free(sess_mgr);
    }
}

struct session_manager *session_manager_new(struct stellar_module_manager *mod_mgr, struct packet_manager *pkt_mgr, struct mq_schema *mq_schema, const char *toml_file)
{
    struct session_manager *sess_mgr = calloc(1, sizeof(struct session_manager));
    if (sess_mgr == NULL)
    {
        SESSION_MANAGER_LOG_ERROR("failed to allocate memory for session_manager");
        return NULL;
    }

    sess_mgr->cfg = session_manager_config_new(toml_file);
    if (sess_mgr->cfg == NULL)
    {
        SESSION_MANAGER_LOG_ERROR("failed to create session_manager_config");
        goto error_out;
    }
    session_manager_config_print(sess_mgr->cfg);

    sess_mgr->schema = session_manager_schema_new(pkt_mgr, mq_schema, sess_mgr);
    if (sess_mgr->schema == NULL)
    {
        goto error_out;
    }

    stellar_module_manager_polling_subscribe(mod_mgr, on_polling, sess_mgr);

    return sess_mgr;

error_out:
    session_manager_free(sess_mgr);
    return NULL;
}

int session_manager_new_session_exdata_index(struct session_manager *sess_mgr, const char *name, exdata_free *func, void *arg)
{
    assert(sess_mgr);
    assert(name);

    return exdata_schema_new_index(sess_mgr->schema->exdata, name, func, arg);
}

int session_manager_subscribe_tcp(struct session_manager *sess_mgr, on_session_message_callback *cb, void *args)
{
    assert(sess_mgr);
    assert(cb);

    return mq_schema_subscribe(sess_mgr->schema->mq, sess_mgr->schema->topic_id_tcp, (on_msg_cb_func *)(void *)cb, args);
}

int session_manager_subscribe_udp(struct session_manager *sess_mgr, on_session_message_callback *cb, void *args)
{
    assert(sess_mgr);
    assert(cb);

    return mq_schema_subscribe(sess_mgr->schema->mq, sess_mgr->schema->topic_id_udp, (on_msg_cb_func *)(void *)cb, args);
}

int session_manager_subscribe_control_packet(struct session_manager *sess_mgr, on_session_message_callback *cb, void *args)
{
    assert(sess_mgr);
    assert(cb);

    return mq_schema_subscribe(sess_mgr->schema->mq, sess_mgr->schema->topic_id_ctrl_pkt, (on_msg_cb_func *)(void *)cb, args);
}

int session_manager_subscribe_tcp_stream(struct session_manager *sess_mgr, on_tcp_payload_callback *cb, void *args)
{
    assert(sess_mgr);
    assert(cb);

    return mq_schema_subscribe(sess_mgr->schema->mq, sess_mgr->schema->topic_id_tcp_stream, (on_msg_cb_func *)(void *)cb, args);
}

int session_manager_init(struct session_manager *sess_mgr, uint16_t thread_id)
{
    assert(sess_mgr);
    assert(thread_id < sess_mgr->cfg->thread_num);
    uint64_t now_ms = clock_get_real_time_ms();

    sess_mgr->cfg->session_id_seed = sess_mgr->cfg->instance_id << 8 | thread_id;
    struct session_manager_runtime *sess_mgr_rt = session_manager_runtime_new(sess_mgr->cfg, now_ms);
    if (sess_mgr_rt == NULL)
    {
        SESSION_MANAGER_LOG_ERROR("failed to create session_manager_runtime");
        return -1;
    }
    else
    {
        sess_mgr->runtime[thread_id] = sess_mgr_rt;
        return 0;
    }
}

void session_manager_clean(struct session_manager *sess_mgr, uint16_t thread_id)
{
    assert(sess_mgr);
    assert(thread_id < sess_mgr->cfg->thread_num);

    struct mq_runtime *mq_rt = stellar_module_manager_get_mq_runtime(sess_mgr->mod_mgr);
    struct session_manager_runtime *sess_mgr_rt = sess_mgr->runtime[thread_id];
    if (sess_mgr_rt == NULL)
    {
        return;
    }

    struct session_manager_stat *stat = session_manager_runtime_get_stat(sess_mgr_rt);
    while (stat->tcp_sess_used || stat->udp_sess_used)
    {
        publish_session_closed_message_batch(sess_mgr, thread_id, UINT64_MAX);
        // here we need to dispatch the message to ensure that the session is cleaned up
        mq_runtime_dispatch(mq_rt);
    }

    SESSION_MANAGER_LOG_INFO("runtime: %p, idx: %d, will be cleaned", sess_mgr_rt, thread_id);
    session_manager_runtime_print_stat(sess_mgr_rt);
    session_manager_runtime_free(sess_mgr_rt);
    sess_mgr_rt = NULL;
}

/******************************************************************************
 * session manager module
 ******************************************************************************/

struct session_manager *stellar_module_get_session_manager(struct stellar_module_manager *mod_mgr)
{
    assert(mod_mgr);
    struct stellar_module *sess_mgr_mod = stellar_module_manager_get_module(mod_mgr, SESSION_MANAGER_MODULE_NAME);
    if (sess_mgr_mod == NULL)
    {
        return NULL;
    }
    return stellar_module_get_ctx(sess_mgr_mod);
}

struct stellar_module *session_manager_on_init(struct stellar_module_manager *mod_mgr)
{
    assert(mod_mgr);
    struct packet_manager *pkt_mgr = stellar_module_get_packet_manager(mod_mgr);
    assert(pkt_mgr);
    struct mq_schema *mq_schema = stellar_module_manager_get_mq_schema(mod_mgr);
    assert(mq_schema);
    const char *toml_file = stellar_module_manager_get_toml_path(mod_mgr);
    assert(toml_file);

    struct session_manager *sess_mgr = session_manager_new(mod_mgr, pkt_mgr, mq_schema, toml_file);
    if (sess_mgr == NULL)
    {
        return NULL;
    }

    struct stellar_module *sess_mgr_mod = stellar_module_new(SESSION_MANAGER_MODULE_NAME, NULL);
    if (sess_mgr_mod == NULL)
    {
        SESSION_MANAGER_LOG_ERROR("failed to create session_manager");
        session_manager_free(sess_mgr);
        return NULL;
    }
    stellar_module_set_ctx(sess_mgr_mod, sess_mgr);

    SESSION_MANAGER_LOG_FATAL("session_manager init");
    return sess_mgr_mod;
}

void session_manager_on_exit(struct stellar_module_manager *mod_mgr __attribute__((unused)), struct stellar_module *mod)
{
    if (mod)
    {
        struct session_manager *sess_mgr = stellar_module_get_ctx(mod);

        session_manager_free(sess_mgr);
        stellar_module_free(mod);
        SESSION_MANAGER_LOG_FATAL("session_manager exit");
    }
}

struct stellar_module *session_manager_on_thread_init(struct stellar_module_manager *mod_mgr, int thread_id, struct stellar_module *mod)
{
    struct session_manager *sess_mgr = stellar_module_get_ctx(mod);
    assert(sess_mgr);
    assert(thread_id < sess_mgr->cfg->thread_num);

    if (session_manager_init(sess_mgr, thread_id) != 0)
    {
        SESSION_MANAGER_LOG_ERROR("failed to int session_manager_init");
        return NULL;
    }
    else
    {
        return mod;
    }
}

void session_manager_on_thread_exit(struct stellar_module_manager *mod_mgr __attribute__((unused)), int thread_id, struct stellar_module *mod)
{
    struct session_manager *sess_mgr = stellar_module_get_ctx(mod);
    assert(sess_mgr);
    assert(thread_id < sess_mgr->cfg->thread_num);

    session_manager_clean(sess_mgr, thread_id);
}