#include <errno.h>
#include <stdio.h>
#include <assert.h>
#include <unistd.h>
#include <string.h>
#include <stdlib.h>
#include <limits.h>
#include <pthread.h>
#include <sys/prctl.h>

#include "stellar/stellar.h"
#include "stellar/module_manager.h"

#include "utils.h"
#include "packet_io.h"
#include "log_internal.h"
#include "stellar_stat.h"
#include "packet_internal.h"
#include "session_internal.h"
#include "session_manager_runtime.h"

#define CORE_LOG_FATAL(format, ...) STELLAR_LOG_FATAL(__thread_local_logger, "core", format, ##__VA_ARGS__)
#define CORE_LOG_ERROR(format, ...) STELLAR_LOG_ERROR(__thread_local_logger, "core", format, ##__VA_ARGS__)
#define CORE_LOG_DEBUG(format, ...) STELLAR_LOG_DEBUG(__thread_local_logger, "core", format, ##__VA_ARGS__)

#ifdef STELLAR_GIT_VERSION
static __attribute__((__used__)) const char *version = STELLAR_GIT_VERSION;
#else
static __attribute__((__used__)) const char *version = "Unknown";
#endif

static const char logo_str[] =
    "        _            _   _\n"
    "  ___  | |_    ___  | | | |   __ _   _ __\n"
    " / __| | __|  / _ \\ | | | |  / _` | | '__|\n"
    " \\__ \\ | |_  |  __/ | | | | | (_| | | |\n"
    " |___/  \\__|  \\___| |_| |_|  \\__,_| |_|\n";

struct stellar_thread
{
    pthread_t tid;
    uint16_t idx;
    uint64_t is_runing;
    struct ip_reassembly *ip_reass;
    struct session_manager_runtime *sess_mgr_rt;
    struct stellar *st;
};

struct stellar_runtime
{
    uint64_t need_exit;
    struct logger *logger;
    struct stellar_stat *stat;
    struct packet_io *packet_io;
    struct mq_schema *mq_schema;
    struct stellar_module_manager *mod_mgr;
    struct stellar_thread threads[MAX_THREAD_NUM];
};

struct stellar_config
{
    uint64_t instance_id;
    struct session_manager_config *sess_mgr_cfg;
    struct ip_reassembly_config *ip_reass_cfg;
    struct packet_io_config *pkt_io_cfg;
    struct stellar_stat_config *stat_cfg;
};

struct stellar
{
    char magic[2]; // for check memory corruption
    struct stellar_config config;
    struct stellar_runtime runtime;
};

static __thread uint16_t __current_thread_idx = UINT16_MAX;

/******************************************************************************
 * Stellar Thread Main Loop
 ******************************************************************************/

static void update_stat(struct session *sess, struct packet *pkt)
{
    enum flow_type type = session_get_flow_type(sess);
    assert(type != FLOW_TYPE_NONE);
    int is_ctrl = packet_is_ctrl(pkt);
    uint16_t len = packet_get_raw_len(pkt);
    switch (packet_get_action(pkt))
    {
    case PACKET_ACTION_DROP:
        session_inc_stat(sess, type, (is_ctrl ? STAT_CONTROL_PACKETS_DROPPED : STAT_RAW_PACKETS_DROPPED), 1);
        session_inc_stat(sess, type, (is_ctrl ? STAT_CONTROL_BYTES_DROPPED : STAT_RAW_BYTES_DROPPED), len);
        break;
    case PACKET_ACTION_FORWARD:
        session_inc_stat(sess, type, (is_ctrl ? STAT_CONTROL_PACKETS_TRANSMITTED : STAT_RAW_PACKETS_TRANSMITTED), 1);
        session_inc_stat(sess, type, (is_ctrl ? STAT_CONTROL_BYTES_TRANSMITTED : STAT_RAW_BYTES_TRANSMITTED), len);
        break;
    default:
        assert(0);
        break;
    }
}

static inline void clean_session(struct session_manager_runtime *sess_mgr_rt, uint64_t now_ms)
{
    struct session *sess = NULL;
    struct session *cleaned_sess[RX_BURST_MAX * 16];
    uint64_t nr_sess_cleaned = session_manager_runtime_clean_session(sess_mgr_rt, now_ms, cleaned_sess, sizeof(cleaned_sess) / sizeof(cleaned_sess[0]));
    for (uint64_t j = 0; j < nr_sess_cleaned; j++)
    {
        sess = cleaned_sess[j];
        // session_exdata_runtime_free(session_get_user_data(sess));
        session_manager_runtime_free_session(sess_mgr_rt, sess);
    }
}

static void *worker_thread(void *arg)
{
    int nr_pkt_received = 0;
    uint64_t now_ms = 0;
    char thd_name[16] = {0};
    struct packet *pkt = NULL;
    struct packet *defraged_pkt = NULL;
    struct packet packets[RX_BURST_MAX];
    struct session *sess = NULL;
    struct stellar_thread *thread = (struct stellar_thread *)arg;
    struct ip_reassembly *ip_reass = thread->ip_reass;
    struct session_manager_runtime *sess_mgr_rt = thread->sess_mgr_rt;
    struct session_manager_stat *sess_stat = session_manager_runtime_get_stat(sess_mgr_rt);
    struct stellar *st = thread->st;
    struct stellar_runtime *runtime = &st->runtime;
    struct packet_io *packet_io = runtime->packet_io;
    struct stellar_module_manager *mod_mgr = runtime->mod_mgr;
    struct mq_runtime *mq_rt = mq_runtime_new(runtime->mq_schema);

    stellar_module_manager_register_thread(mod_mgr, thread->tid, mq_rt);

    struct thread_stat thr_stat = {
        .pkt_io = packet_io_stat(packet_io, thread->idx),
        .ip_reass = ip_reassembly_stat(ip_reass),
        .sess_mgr = session_manager_runtime_get_stat(sess_mgr_rt),
    };
    uint16_t thr_idx = thread->idx;

    __current_thread_idx = thr_idx;
    __thread_local_logger = runtime->logger;

    memset(packets, 0, sizeof(packets));

    for (int i = 0; i < RX_BURST_MAX; i++)
    {
        packet_set_user_data(&packets[i], (void *)mod_mgr);
    }

    snprintf(thd_name, sizeof(thd_name), "stellar:%d", thr_idx);
    prctl(PR_SET_NAME, (unsigned long long)thd_name, NULL, NULL, NULL);

    if (packet_io_init(packet_io, thr_idx) != 0)
    {
        CORE_LOG_ERROR("unable to init packet io");
        return NULL;
    }

    ATOMIC_SET(&thread->is_runing, 1);
    CORE_LOG_FATAL("worker thread %d runing", thr_idx);

    while (ATOMIC_READ(&runtime->need_exit) == 0)
    {
        /*
         * We use the system's real time instead of monotonic time for the following reasons:
         *     -> Session creation/closure times require real time (e.g., for logging session activities).
         *     -> Session ID generation relies on real time        (e.g., for reverse calculating session creation time from the session ID).
         *
         * Note: Modifying the system time will affect the timing wheel, impacting session expiration, IP reassembly expiration, and TCP reassembly expiration.
         * Suggestion: After modifying the system time, restart the service to ensure consistent timing.
         */
        now_ms = clock_get_real_time_ms();
        nr_pkt_received = packet_io_ingress(packet_io, thr_idx, packets, RX_BURST_MAX);
        if (nr_pkt_received == 0)
        {
            goto idle_tasks;
        }

        for (int i = 0; i < nr_pkt_received; i++)
        {
            sess = NULL;
            defraged_pkt = NULL;
            pkt = &packets[i];

            // plugin_manager_on_packet_input(plug_mgr, pkt);
            if (packet_is_fragment(pkt))
            {
                defraged_pkt = ip_reassembly_packet(ip_reass, pkt, now_ms);
                if (defraged_pkt == NULL)
                {
                    goto fast_path;
                }
                else
                {
                    pkt = defraged_pkt;
                    // plugin_manager_on_packet_input(plug_mgr, defraged_pkt);
                }
            }

            sess = session_manager_runtime_lookup_session_by_packet(sess_mgr_rt, pkt);
            if (sess == NULL)
            {
                sess = session_manager_runtime_new_session(sess_mgr_rt, pkt, now_ms);
                if (sess == NULL)
                {
                    goto fast_path;
                }
                // struct exdata_runtime *per_sess_exdata=session_exdata_runtime_new(st);
                // session_set_user_data(sess, per_sess_exdata);
            }
            else
            {
                if (session_manager_runtime_update_session(sess_mgr_rt, sess, pkt, now_ms) == -1)
                {
                    goto fast_path;
                }
            }

        fast_path:
            if (pkt == defraged_pkt)
            {
                // plugin_manager_on_packet_output(plug_mgr, defraged_pkt);
                // plugin_manager_on_packet_output(plug_mgr, &packets[i]);
            }
            else
            {
                // plugin_manager_on_packet_output(plug_mgr, pkt);
            }

            if (sess)
            {
                if (session_get_current_state(sess) == SESSION_STATE_DISCARD)

                {
                    packet_set_action(pkt, PACKET_ACTION_DROP);
                }

                update_stat(sess, pkt);
                session_set_current_packet(sess, NULL);
                session_set_flow_type(sess, FLOW_TYPE_NONE);
            }

            if (packet_get_action(pkt) == PACKET_ACTION_DROP)
            {
                if (pkt == defraged_pkt)
                {
                    packet_io_drop(packet_io, thr_idx, &packets[i], 1);
                    packet_free(defraged_pkt);
                }
                else
                {
                    packet_io_drop(packet_io, thr_idx, pkt, 1);
                }
            }
            else // PACKET_ACTION_FORWARD
            {
                if (pkt == defraged_pkt)
                {
                    // TODO
                    // copy meta from defraged_pkt to packets[i]
                    packet_io_egress(packet_io, thr_idx, &packets[i], 1);
                    packet_free(defraged_pkt);
                }
                else
                {
                    packet_io_egress(packet_io, thr_idx, pkt, 1);
                }
            }
        }

    idle_tasks:
        clean_session(sess_mgr_rt, now_ms);
        ip_reassembly_expire(ip_reass, now_ms);
        // plugin_manager_on_polling(plug_mgr);
        stellar_stat_merge(runtime->stat, &thr_stat, thr_idx, now_ms);

        if (nr_pkt_received == 0)
        {
            packet_io_yield(packet_io, thr_idx);
        }
    }

    // before exit wait all session close
    while (sess_stat->tcp_sess_used > 0 || sess_stat->udp_sess_used > 0)
    {
        now_ms = clock_get_real_time_ms();
        clean_session(sess_mgr_rt, now_ms);
        usleep(1000); // 1ms
    }

    stellar_stat_merge(runtime->stat, &thr_stat, thread->idx, UINT64_MAX);
    stellar_stat_print(runtime->stat, &thr_stat, thread->idx);

    mq_runtime_free(mq_rt);

    ATOMIC_SET(&thread->is_runing, 0);
    CORE_LOG_FATAL("worker thread %d exit", thr_idx);

    return NULL;
}

/******************************************************************************
 * Stellar Main Function
 ******************************************************************************/

static int stellar_thread_init(struct stellar *st)
{
    struct stellar_runtime *runtime = &st->runtime;
    struct stellar_config *config = &st->config;

    uint64_t now_ms = clock_get_real_time_ms();
    for (uint16_t i = 0; i < config->pkt_io_cfg->nr_worker_thread; i++)
    {
        struct stellar_thread *thread = &runtime->threads[i];
        thread->idx = i;
        thread->is_runing = 0;
        thread->st = st;

        config->sess_mgr_cfg->session_id_seed = config->instance_id << 8 | i;
        thread->sess_mgr_rt = session_manager_runtime_new(config->sess_mgr_cfg, now_ms);
        if (thread->sess_mgr_rt == NULL)
        {
            CORE_LOG_ERROR("unable to create session manager");
            return -1;
        }

        thread->ip_reass = ip_reassembly_new(config->ip_reass_cfg, now_ms);
        if (thread->ip_reass == NULL)
        {
            CORE_LOG_ERROR("unable to create ip reassemble manager");
            return -1;
        }
    }

    return 0;
}

static int stellar_thread_run(struct stellar *st)
{
    struct stellar_runtime *runtime = &st->runtime;
    struct stellar_config *config = &st->config;

    for (uint16_t i = 0; i < config->pkt_io_cfg->nr_worker_thread; i++)
    {
        struct stellar_thread *thread = &runtime->threads[i];
        if (pthread_create(&thread->tid, NULL, worker_thread, (void *)thread) < 0)
        {
            CORE_LOG_ERROR("unable to create worker thread, error %d: %s", errno, strerror(errno));
            return -1;
        }
    }

    return 0;
}

static void stellar_thread_join(struct stellar *st)
{
    struct stellar_runtime *runtime = &st->runtime;
    struct stellar_config *config = &st->config;

    CORE_LOG_FATAL("waiting worker thread exit");
    for (uint16_t i = 0; i < config->pkt_io_cfg->nr_worker_thread; i++)
    {
        struct stellar_thread *thread = &runtime->threads[i];
        pthread_join(thread->tid, NULL);

        ip_reassembly_free(thread->ip_reass);
        session_manager_runtime_free(thread->sess_mgr_rt);
    }
    CORE_LOG_FATAL("all worker thread exited");
}

struct stellar *stellar_new(const char *stellar_cfg_file, const char *plugin_cfg_file, const char *log_cfg_file)
{
    if (stellar_cfg_file == NULL)
    {
        printf("stellar config file is null\n");
        return NULL;
    }
    if (plugin_cfg_file == NULL)
    {
        printf("plugin config file is null\n");
        return NULL;
    }
    if (log_cfg_file == NULL)
    {
        printf("log config file is null\n");
        return NULL;
    }

    struct stellar *st = (struct stellar *)calloc(1, sizeof(struct stellar));
    if (st == NULL)
    {
        return NULL;
    }
    st->magic[0] = 0x4d;
    st->magic[1] = 0x5a;
    struct stellar_runtime *runtime = &st->runtime;
    struct stellar_config *config = &st->config;

    runtime->logger = log_new(log_cfg_file);
    if (runtime->logger == NULL)
    {
        printf("unable to create logger");
        goto error_out;
    }
    __thread_local_logger = runtime->logger;
    CORE_LOG_FATAL("stellar start (version: %s)\n %s", version, logo_str);
    CORE_LOG_FATAL("stellar config file: %s, plugin config file: %s, log config file: %s", stellar_cfg_file, plugin_cfg_file, log_cfg_file);

    if (load_and_validate_toml_integer_config(stellar_cfg_file, "instance.id", (uint64_t *)&config->instance_id, 0, 4095) != 0)
    {
        CORE_LOG_ERROR("unable to load instance id");
        goto error_out;
    }

    config->sess_mgr_cfg = session_manager_config_new(stellar_cfg_file);
    if (config->sess_mgr_cfg == NULL)
    {
        CORE_LOG_ERROR("unable to create session manager config");
        goto error_out;
    }
    config->ip_reass_cfg = ip_reassembly_config_new(stellar_cfg_file);
    if (config->ip_reass_cfg == NULL)
    {
        CORE_LOG_ERROR("unable to create ip reassembly config");
        goto error_out;
    }
    config->pkt_io_cfg = packet_io_config_new(stellar_cfg_file);
    if (config->pkt_io_cfg == NULL)
    {
        CORE_LOG_ERROR("unable to create packet io config");
        goto error_out;
    }
    config->stat_cfg = stellar_stat_config_new(stellar_cfg_file);
    if (config->stat_cfg == NULL)
    {
        CORE_LOG_ERROR("unable to create stellar stat config");
        goto error_out;
    }
    stellar_stat_config_print(config->stat_cfg);
    packet_io_config_print(config->pkt_io_cfg);
    ip_reassembly_config_print(config->ip_reass_cfg);
    session_manager_config_print(config->sess_mgr_cfg);

    runtime->stat = stellar_stat_new(config->stat_cfg, clock_get_real_time_ms());
    if (runtime->stat == NULL)
    {
        CORE_LOG_ERROR("unable to create stellar stat");
        goto error_out;
    }
    runtime->mq_schema = mq_schema_new();
    runtime->mod_mgr = stellar_module_manager_new(plugin_cfg_file, config->pkt_io_cfg->nr_worker_thread, runtime->mq_schema);
    if (runtime->mod_mgr == NULL)
    {
        CORE_LOG_ERROR("unable to create plugin manager");
        goto error_out;
    }

    runtime->packet_io = packet_io_new(config->pkt_io_cfg);
    if (runtime->packet_io == NULL)
    {
        CORE_LOG_ERROR("unable to create packet io");
        goto error_out;
    }

    if (stellar_thread_init(st) != 0)
    {
        CORE_LOG_ERROR("unable to init thread context");
        goto error_out;
    }

    return st;

error_out:
    if (st == NULL)
    {
        stellar_free(st);
        st = NULL;
    }

    return NULL;
}

void stellar_run(struct stellar *st)
{
    if (st == NULL)
    {
        return;
    }

    struct stellar_runtime *runtime = &st->runtime;

    if (stellar_thread_run(st) != 0)
    {
        CORE_LOG_ERROR("unable to create worker thread");
        return;
    }

    while (!ATOMIC_READ(&runtime->need_exit))
    {
        if (st->magic[0] != 0x4d || st->magic[1] != 0x5a)
        {
            CORE_LOG_FATAL("memory corruption detected");
            ATOMIC_SET(&runtime->need_exit, 1);
            break;
        }

        stellar_stat_output(runtime->stat, clock_get_real_time_ms());
        usleep(1000); // 1ms

        // only available in pcap mode
        if (packet_io_isbreak(runtime->packet_io))
        {
            ATOMIC_SET(&runtime->need_exit, 1);
            CORE_LOG_FATAL("notify worker thread to exit");
            break;
        }
    }

    stellar_thread_join(st);
}

void stellar_free(struct stellar *st)
{
    if (st)
    {
        struct stellar_runtime *runtime = &st->runtime;
        struct stellar_config *config = &st->config;

        packet_io_free(runtime->packet_io);
        stellar_module_manager_free(runtime->mod_mgr);
        mq_schema_free(runtime->mq_schema);
        stellar_stat_free(runtime->stat);

        session_manager_config_free(config->sess_mgr_cfg);
        ip_reassembly_config_free(config->ip_reass_cfg);
        packet_io_config_free(config->pkt_io_cfg);
        stellar_stat_config_free(config->stat_cfg);

        CORE_LOG_FATAL("stellar exit\n");
        log_free(runtime->logger);

        free(st);
        st = NULL;
    }
}

void stellar_loopbreak(struct stellar *st)
{
    if (st)
    {
        struct stellar_runtime *runtime = &st->runtime;
        ATOMIC_SET(&runtime->need_exit, 1);
    }
}

void stellar_reload_log_level(struct stellar *st)
{
    if (st)
    {
        log_reload_level(st->runtime.logger);
    }
}

/******************************************************************************
 * Stellar Utility Function
 ******************************************************************************/

// only send user build packet, can't send packet which come from network
void stellar_send_build_packet(struct stellar *st, struct packet *pkt)
{
    uint16_t thr_idx = stellar_module_manager_get_thread_id(st->runtime.mod_mgr);
    struct packet_io *packet_io = st->runtime.packet_io;
    struct session_manager_runtime *sess_mgr_rt = st->runtime.threads[thr_idx].sess_mgr_rt;
    session_manager_runtime_record_duplicated_packet(sess_mgr_rt, pkt);

    if (packet_get_origin_ctx(pkt))
    {
        // TODO
        abort();
        packet_io_egress(packet_io, thr_idx, pkt, 1);
    }
    else
    {
        packet_io_inject(packet_io, thr_idx, pkt, 1);
    }
}

int stellar_get_worker_thread_num(struct stellar *st)
{
    return st->config.pkt_io_cfg->nr_worker_thread;
}

uint16_t stellar_get_current_thread_index()
{
    if (__current_thread_idx == UINT16_MAX)
    {
        printf("get current thread index before set\n");
        abort();
        return UINT16_MAX;
    }
    else
    {
        return __current_thread_idx;
    }
}

struct logger *stellar_get_logger(struct stellar *st)
{
    if (st)
    {
        return st->runtime.logger;
    }
    else
    {
        return NULL;
    }
}