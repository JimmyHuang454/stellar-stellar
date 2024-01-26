#ifndef _TEST_STATE_MACHINE_H
#define _TEST_STATE_MACHINE_H

#ifdef __cpluscplus
extern "C"
{
#endif

#include <gtest/gtest.h>

#include "session_private.h"
#include "timestamp.h"
#include "session_manager.h"
#include "ipv4_helpers.h"
#include "tcp_helpers.h"
#include "test_packets.h"

struct session_manager_config config = {
    // max session number
    .max_tcp_session_num = 3,
    .max_udp_session_num = 3,

    // session overload
    .tcp_overload_evict_old_sess = 1, // 1: evict old session, 0: bypass new session
    .udp_overload_evict_old_sess = 1, // 1: evict old session, 0: bypass new session

    // tcp timeout
    .tcp_timeout_init = 2,
    .tcp_timeout_handshake = 2,
    .tcp_timeout_data = 2,
    .tcp_timeout_half_closed = 2,
    .tcp_timeout_time_wait = 2,
    .tcp_timeout_discard = 2,

    // udp timeout
    .udp_timeout_data = 2,

    // tcp duplicate packet filter
    .tcp_dupkt_filter_enable = 1,
    .tcp_dupkt_filter_capacity = 1000,
    .tcp_dupkt_filter_timeout = 10,
    .tcp_dupkt_filter_error_rate = 0.0001,

    // udp eviction filter
    .udp_eviction_filter_enable = 1,
    .udp_eviction_filter_capacity = 1000,
    .udp_eviction_filter_timeout = 10,
    .udp_eviction_filter_error_rate = 0.0001,
};

__attribute__((unused)) static void __session_dispatch(struct session *sess)
{
    if (sess == NULL)
    {
        return;
    }

    printf("\n");
    printf("=> session dispatch: %p\n", sess);
    session_dump(sess);
    printf("<= session dispatch\n");
    printf("\n");

    session_set0_cur_pkt(sess, NULL);
    session_set_cur_dir(sess, SESSION_DIR_NONE);
}

__attribute__((unused)) static void __session_manager_wait(struct session_manager *mgr, enum closing_reasion reason)
{
    struct session *sess;
    for (int i = 0; i < 5; i++)
    {
        timestamp_update();
        sess = session_manager_get_expired_session(mgr);
        __session_dispatch(sess);
        if (sess && session_get_state(sess) == SESSION_STATE_CLOSING)
        {
            EXPECT_TRUE(session_get_closing_reasion(sess) == reason);
        }
        sess = session_manager_get_evicted_session(mgr);
        __session_dispatch(sess);
        if (sess && session_get_state(sess) == SESSION_STATE_CLOSING)
        {
            EXPECT_TRUE(session_get_closing_reasion(sess) == reason);
        }
        sleep(1);
    }
}

__attribute__((unused)) static void __session_manager_check_counter(struct session_manager *mgr,
                                                                    uint64_t tcp_opening_sess_num, uint64_t tcp_active_sess_num, uint64_t tcp_closing_sess_num,
                                                                    uint64_t udp_opening_sess_num, uint64_t udp_active_sess_num, uint64_t udp_closing_sess_num,
                                                                    uint64_t tcp_overload_evict_new_sess_num, uint64_t tcp_overload_evict_old_sess_num,
                                                                    uint64_t udp_overload_evict_new_sess_num, uint64_t udp_overload_evict_old_sess_num)
{
    struct session_counter counter;
    session_manager_get_session_counter(mgr, &counter);

    EXPECT_TRUE(counter.tcp_sess_num == tcp_opening_sess_num + tcp_active_sess_num + tcp_closing_sess_num);
    EXPECT_TRUE(counter.tcp_opening_sess_num == tcp_opening_sess_num);
    EXPECT_TRUE(counter.tcp_active_sess_num == tcp_active_sess_num);
    EXPECT_TRUE(counter.tcp_closing_sess_num == tcp_closing_sess_num);

    EXPECT_TRUE(counter.udp_sess_num == udp_opening_sess_num + udp_active_sess_num + udp_closing_sess_num);
    EXPECT_TRUE(counter.udp_opening_sess_num == udp_opening_sess_num);
    EXPECT_TRUE(counter.udp_active_sess_num == udp_active_sess_num);
    EXPECT_TRUE(counter.udp_closing_sess_num == udp_closing_sess_num);

    EXPECT_TRUE(counter.tcp_overload_evict_new_sess_num == tcp_overload_evict_new_sess_num);
    EXPECT_TRUE(counter.tcp_overload_evict_old_sess_num == tcp_overload_evict_old_sess_num);
    EXPECT_TRUE(counter.udp_overload_evict_new_sess_num == udp_overload_evict_new_sess_num);
    EXPECT_TRUE(counter.udp_overload_evict_old_sess_num == udp_overload_evict_old_sess_num);
}

__attribute__((unused)) static void __session_manager_check_tcp_timeout_init(struct session_manager *mgr, struct session_manager_config *config)
{
    struct session *sess;
    uint64_t interval;
    uint64_t timeout_time = timestamp_get_sec() + config->tcp_timeout_init;
    printf("\n=> tcp_timeout_init\n");
    for (uint64_t i = 0; i <= config->tcp_timeout_init; i++)
    {
        timestamp_update();

        sess = session_manager_get_expired_session(mgr);
        interval = session_manager_get_expire_interval(mgr);

        if (i == config->tcp_timeout_init)
        {
            printf("timeout_time: %lu, curr_time: %lu, session expired\n",
                   timeout_time, timestamp_get_sec());

            __session_manager_check_counter(mgr, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0);
            EXPECT_TRUE(sess != NULL);
            break;
        }
        else
        {
            printf("timeout_time: %lu, curr_time: %lu, interval : %lu, session not expire\n",
                   timeout_time, timestamp_get_sec(), interval);

            EXPECT_TRUE(interval <= config->tcp_timeout_init);
            __session_manager_check_counter(mgr, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0);
            EXPECT_TRUE(sess == NULL);
        }
        sleep(1);
    }
    printf("<= tcp_timeout_init\n\n");
}

__attribute__((unused)) static void __session_manager_check_tcp_timeout_handshake(struct session_manager *mgr, struct session_manager_config *config)
{
    struct session *sess;
    uint64_t interval;
    uint64_t timeout_time = timestamp_get_sec() + config->tcp_timeout_handshake;
    printf("\n=> tcp_timeout_handshake\n");
    for (uint64_t i = 0; i <= config->tcp_timeout_handshake; i++)
    {
        timestamp_update();

        sess = session_manager_get_expired_session(mgr);
        interval = session_manager_get_expire_interval(mgr);

        if (i == config->tcp_timeout_handshake)
        {
            printf("timeout_time: %lu, curr_time: %lu, session expired\n",
                   timeout_time, timestamp_get_sec());

            __session_manager_check_counter(mgr, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0);
            EXPECT_TRUE(sess != NULL);
            break;
        }
        else
        {
            printf("timeout_time: %lu, curr_time: %lu, interval : %lu, session not expire\n",
                   timeout_time, timestamp_get_sec(), interval);

            EXPECT_TRUE(interval <= config->tcp_timeout_handshake);
            __session_manager_check_counter(mgr, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0);
            EXPECT_TRUE(sess == NULL);
        }
        sleep(1);
    }
    printf("<= tcp_timeout_handshake\n\n");
}

__attribute__((unused)) static void __session_manager_check_tcp_timeout_data(struct session_manager *mgr, struct session_manager_config *config)
{
    struct session *sess;
    uint64_t interval;
    uint64_t timeout_time = timestamp_get_sec() + config->tcp_timeout_data;
    printf("\n=> tcp_timeout_data\n");
    for (uint64_t i = 0; i <= config->tcp_timeout_data; i++)
    {
        timestamp_update();

        sess = session_manager_get_expired_session(mgr);
        interval = session_manager_get_expire_interval(mgr);

        if (i == config->tcp_timeout_data)
        {
            printf("timeout_time: %lu, curr_time: %lu, session expired\n",
                   timeout_time, timestamp_get_sec());

            __session_manager_check_counter(mgr, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0);
            EXPECT_TRUE(sess != NULL);
            break;
        }
        else
        {
            printf("timeout_time: %lu, curr_time: %lu, interval : %lu, session not expire\n",
                   timeout_time, timestamp_get_sec(), interval);

            EXPECT_TRUE(interval <= config->tcp_timeout_data);
            __session_manager_check_counter(mgr, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0);
            EXPECT_TRUE(sess == NULL);
        }
        sleep(1);
    }
    printf("<= tcp_timeout_data\n\n");
}

__attribute__((unused)) static void __session_manager_check_tcp_timeout_half_closed(struct session_manager *mgr, struct session_manager_config *config, enum session_state curr_state)
{
    EXPECT_TRUE(curr_state == SESSION_STATE_OPENING || curr_state == SESSION_STATE_ACTIVE);

    struct session *sess;
    uint64_t interval;
    uint64_t timeout_time = timestamp_get_sec() + config->tcp_timeout_half_closed;
    printf("\n=> tcp_timeout_half_closed\n");
    for (uint64_t i = 0; i <= config->tcp_timeout_half_closed; i++)
    {
        timestamp_update();

        sess = session_manager_get_expired_session(mgr);
        interval = session_manager_get_expire_interval(mgr);

        if (i == config->tcp_timeout_half_closed)
        {
            printf("timeout_time: %lu, curr_time: %lu, session expired\n",
                   timeout_time, timestamp_get_sec());

            __session_manager_check_counter(mgr, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0);
            EXPECT_TRUE(sess != NULL);
            break;
        }
        else
        {
            printf("timeout_time: %lu, curr_time: %lu, interval : %lu, session not expire\n",
                   timeout_time, timestamp_get_sec(), interval);

            EXPECT_TRUE(interval <= config->tcp_timeout_half_closed);
            if (curr_state == SESSION_STATE_OPENING)
            {
                __session_manager_check_counter(mgr, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0);
            }
            if (curr_state == SESSION_STATE_ACTIVE)
            {
                __session_manager_check_counter(mgr, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0);
            }
            EXPECT_TRUE(sess == NULL);
        }
        sleep(1);
    }
    printf("<= tcp_timeout_half_closed\n\n");
}

__attribute__((unused)) static void __session_manager_check_tcp_timeout_time_wait(struct session_manager *mgr, struct session_manager_config *config)
{
    struct session *sess;
    uint64_t interval;
    uint64_t timeout_time = timestamp_get_sec() + config->tcp_timeout_time_wait;
    printf("\n=> tcp_timeout_time_wait\n");
    for (uint64_t i = 0; i <= config->tcp_timeout_time_wait; i++)
    {
        timestamp_update();

        sess = session_manager_get_expired_session(mgr);
        interval = session_manager_get_expire_interval(mgr);

        if (i == config->tcp_timeout_time_wait)
        {
            printf("timeout_time: %lu, curr_time: %lu, session expired\n",
                   timeout_time, timestamp_get_sec());

            __session_manager_check_counter(mgr, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
            EXPECT_TRUE(sess == NULL);
            break;
        }
        else
        {
            printf("timeout_time: %lu, curr_time: %lu, interval : %lu, session not expire\n",
                   timeout_time, timestamp_get_sec(), interval);

            EXPECT_TRUE(interval <= config->tcp_timeout_init);
            __session_manager_check_counter(mgr, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0);
            EXPECT_TRUE(sess == NULL);
        }
        sleep(1);
    }
    printf("<= tcp_timeout_time_wait\n\n");
}

__attribute__((unused)) static void __session_manager_check_udp_timeout_data(struct session_manager *mgr, struct session_manager_config *config, enum session_state curr_state)
{
    EXPECT_TRUE(curr_state == SESSION_STATE_OPENING || curr_state == SESSION_STATE_ACTIVE);

    struct session *sess;
    uint64_t interval;
    uint64_t timeout_time = timestamp_get_sec() + config->udp_timeout_data;
    printf("\n=> udp_timeout_data\n");
    for (uint64_t i = 0; i <= config->udp_timeout_data; i++)
    {
        timestamp_update();

        sess = session_manager_get_expired_session(mgr);
        interval = session_manager_get_expire_interval(mgr);

        if (i == config->udp_timeout_data)
        {
            printf("timeout_time: %lu, curr_time: %lu, session expired\n",
                   timeout_time, timestamp_get_sec());

            __session_manager_check_counter(mgr, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0);
            EXPECT_TRUE(sess != NULL);
            break;
        }
        else
        {
            printf("timeout_time: %lu, curr_time: %lu, interval : %lu, session not expire\n",
                   timeout_time, timestamp_get_sec(), interval);

            EXPECT_TRUE(interval <= config->udp_timeout_data);
            if (curr_state == SESSION_STATE_OPENING)
            {
                __session_manager_check_counter(mgr, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0);
            }
            if (curr_state == SESSION_STATE_ACTIVE)
            {
                __session_manager_check_counter(mgr, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0);
            }

            EXPECT_TRUE(sess == NULL);
        }
        sleep(1);
    }
    printf("<= udp_timeout_data\n\n");
}

#ifdef __cpluscplus
}
#endif

#endif
