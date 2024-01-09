#include <gtest/gtest.h>

#include "session_private.h"
#include "session_manager.h"
#include "timestamp.h"
#include "test_packets.h"

/******************************************************************************
 * plugin
 ******************************************************************************/

uint8_t plugin_ex = 0;
const char *plugin_ctx = "hello world";

void plugin_session_ex_free(struct session *sess, uint8_t idx, void *ex_ptr, void *arg)
{
    EXPECT_STREQ((char *)ex_ptr, "123");
    free(ex_ptr);
}

void plugin_init(void)
{
    plugin_ex = session_get_ex_new_index("plugin_ex", plugin_session_ex_free, NULL);
}

void plugin_dispatch(struct session *sess, uint32_t event, void *arg)
{
    printf("\n");
    printf("=> plugin_dispatch handle session: %p, event: \"%s\", arg: %s\n", sess, session_event_tostring((enum session_event)event), (const char *)arg);
    session_dump(sess);
    if (event == SESSION_EVENT_OPENING)
    {
        char *pluin_ex = strdup("123");
        session_set_ex_data(sess, plugin_ex, pluin_ex);
    }
    else
    {
        char *pluin_ex = (char *)session_get0_ex_data(sess, plugin_ex);
        EXPECT_STREQ(pluin_ex, "123");
    }
    printf("<= plugin_dispatch\n");
    printf("\n");
}

/******************************************************************************
 * test case: INIT -> OPENING
 ******************************************************************************/

#if 1
/*
 * packet: tcp syn packet
 *
 * note: the syn packet can trigger a change in session status from INIT to OPENING
 *       only trigger OPENING event
 */
TEST(SESSION_MANAGER, INIT_TO_OPENING_BY_SYN)
{
    char buffer[1024];
    uint64_t max_session_num = 16;
    struct packet pkt;
    struct session *sess = NULL;
    struct session_manager *mgr = NULL;

    timestamp_update();
    plugin_init();

    mgr = session_manager_create(max_session_num);
    EXPECT_TRUE(mgr != NULL);
    session_manager_set_session_eventcb(mgr, plugin_dispatch, (void *)plugin_ctx);
    session_manager_set_timeout_toclosing(mgr, 1000);
    session_manager_set_timeout_toclosed(mgr, 2000);

    packet_parse(&pkt, (const char *)tcp_pkt1_c2s_syn, sizeof(tcp_pkt1_c2s_syn));
    sess = session_manager_update(mgr, &pkt);
    EXPECT_TRUE(sess);

    // check session info
    EXPECT_TRUE(session_get_id(sess) == 0);
    memset(buffer, 0, sizeof(buffer));
    tuple6_tostring(session_get0_tuple6(sess), buffer, sizeof(buffer));
    EXPECT_STREQ(buffer, "192.168.38.105:60111 -> 93.184.216.34:80, proto: 6, zone: 0");
    EXPECT_TRUE(session_get_tuple6_dir(sess) == SESSION_DIR_C2S);
    EXPECT_TRUE(session_get_state(sess) == SESSION_STATE_OPENING);
    EXPECT_TRUE(session_get_type(sess) == SESSION_TYPE_TCP);
    EXPECT_TRUE(session_get_c2s_bytes(sess) == 78);
    EXPECT_TRUE(session_get_s2c_bytes(sess) == 0);
    EXPECT_TRUE(session_get_c2s_packets(sess) == 1);
    EXPECT_TRUE(session_get_s2c_packets(sess) == 0);
    EXPECT_TRUE(session_get_create_time(sess) != 0);
    EXPECT_TRUE(session_get_last_time(sess) != 0);
    EXPECT_TRUE(session_get_create_time(sess) == session_get_last_time(sess));
    EXPECT_TRUE(session_get0_cur_pkt(sess) == &pkt);
    EXPECT_TRUE(session_get_cur_dir(sess) == SESSION_DIR_C2S);
    EXPECT_TRUE((uint64_t)session_get0_ex_data(sess, tcp_builtin_ex) == TCP_SYN_RECVED);

    // check session manager info
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_TCP, SESSION_STATE_OPENING) == 1);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_TCP, SESSION_STATE_CLOSING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_TCP, SESSION_STATE_ACTIVE) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_UDP, SESSION_STATE_OPENING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_UDP, SESSION_STATE_CLOSING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_UDP, SESSION_STATE_ACTIVE) == 0);

    session_manager_dispatch(mgr, sess);
    for (int i = 0; i < 4; i++)
    {
        timestamp_update();
        session_manager_dispatch(mgr, session_manager_expire(mgr));
        sleep(1);
    }

    // check sess mgr
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_TCP, SESSION_STATE_OPENING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_TCP, SESSION_STATE_CLOSING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_TCP, SESSION_STATE_ACTIVE) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_UDP, SESSION_STATE_OPENING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_UDP, SESSION_STATE_CLOSING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_UDP, SESSION_STATE_ACTIVE) == 0);

    // destory
    session_manager_destroy(mgr);
}
#endif

#if 1
/*
 * packet: tcp synack packet
 *
 * note: the synack packet can trigger a change in session status from INIT to OPENING
 *       only trigger OPENING event
 */
TEST(SESSION_MANAGER, INIT_TO_OPENING_BY_SYNACK)
{
    char buffer[1024];
    uint64_t max_session_num = 16;
    struct packet pkt;
    struct session *sess = NULL;
    struct session_manager *mgr = NULL;

    timestamp_update();
    plugin_init();

    mgr = session_manager_create(max_session_num);
    EXPECT_TRUE(mgr != NULL);
    session_manager_set_session_eventcb(mgr, plugin_dispatch, (void *)plugin_ctx);
    session_manager_set_timeout_toclosing(mgr, 1000);
    session_manager_set_timeout_toclosed(mgr, 2000);

    packet_parse(&pkt, (const char *)tcp_pkt2_s2c_syn_ack, sizeof(tcp_pkt2_s2c_syn_ack));
    sess = session_manager_update(mgr, &pkt);
    EXPECT_TRUE(sess);

    // check session info
    EXPECT_TRUE(session_get_id(sess) == 0);
    memset(buffer, 0, sizeof(buffer));
    tuple6_tostring(session_get0_tuple6(sess), buffer, sizeof(buffer));
    EXPECT_STREQ(buffer, "93.184.216.34:80 -> 192.168.38.105:60111, proto: 6, zone: 0");
    EXPECT_TRUE(session_get_tuple6_dir(sess) == SESSION_DIR_S2C);
    EXPECT_TRUE(session_get_state(sess) == SESSION_STATE_OPENING);
    EXPECT_TRUE(session_get_type(sess) == SESSION_TYPE_TCP);
    EXPECT_TRUE(session_get_c2s_bytes(sess) == 0);
    EXPECT_TRUE(session_get_s2c_bytes(sess) == 74);
    EXPECT_TRUE(session_get_c2s_packets(sess) == 0);
    EXPECT_TRUE(session_get_s2c_packets(sess) == 1);
    EXPECT_TRUE(session_get_create_time(sess) != 0);
    EXPECT_TRUE(session_get_last_time(sess) != 0);
    EXPECT_TRUE(session_get_create_time(sess) == session_get_last_time(sess));
    EXPECT_TRUE(session_get0_cur_pkt(sess) == &pkt);
    EXPECT_TRUE(session_get_cur_dir(sess) == SESSION_DIR_S2C);
    EXPECT_TRUE((uint64_t)session_get0_ex_data(sess, tcp_builtin_ex) == TCP_SYNACK_RECVED);

    // check session manager info
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_TCP, SESSION_STATE_OPENING) == 1);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_TCP, SESSION_STATE_CLOSING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_TCP, SESSION_STATE_ACTIVE) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_UDP, SESSION_STATE_OPENING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_UDP, SESSION_STATE_CLOSING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_UDP, SESSION_STATE_ACTIVE) == 0);

    session_manager_dispatch(mgr, sess);
    for (int i = 0; i < 4; i++)
    {
        timestamp_update();
        session_manager_dispatch(mgr, session_manager_expire(mgr));
        sleep(1);
    }

    // check sess mgr
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_TCP, SESSION_STATE_OPENING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_TCP, SESSION_STATE_CLOSING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_TCP, SESSION_STATE_ACTIVE) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_UDP, SESSION_STATE_OPENING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_UDP, SESSION_STATE_CLOSING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_UDP, SESSION_STATE_ACTIVE) == 0);

    // destory
    session_manager_destroy(mgr);
}
#endif

/******************************************************************************
 * test case: INIT -> ACTIVE
 ******************************************************************************/

#if 1
/*
 * packet: udp c2s packet
 *
 * note: the udp c2s packet can trigger a change in session status from INIT to ACTIVE
 *       trigger OPENING and ACTIVE event
 */
TEST(SESSION_MANAGER, INIT_TO_ACTIVE_BY_UDP_C2S)
{
    char buffer[1024];
    uint64_t max_session_num = 16;
    struct packet pkt;
    struct session *sess = NULL;
    struct session_manager *mgr = NULL;

    timestamp_update();
    plugin_init();

    mgr = session_manager_create(max_session_num);
    EXPECT_TRUE(mgr != NULL);
    session_manager_set_session_eventcb(mgr, plugin_dispatch, (void *)plugin_ctx);
    session_manager_set_timeout_toclosing(mgr, 1000);
    session_manager_set_timeout_toclosed(mgr, 2000);

    packet_parse(&pkt, (const char *)udp_pkt1_dns_req, sizeof(udp_pkt1_dns_req));
    sess = session_manager_update(mgr, &pkt);
    EXPECT_TRUE(sess);

    // check session info
    EXPECT_TRUE(session_get_id(sess) == 0);
    memset(buffer, 0, sizeof(buffer));
    tuple6_tostring(session_get0_tuple6(sess), buffer, sizeof(buffer));
    EXPECT_STREQ(buffer, "192.168.38.105:61099 -> 121.14.154.93:53, proto: 17, zone: 0");
    EXPECT_TRUE(session_get_tuple6_dir(sess) == SESSION_DIR_C2S);
    EXPECT_TRUE(session_get_state(sess) == SESSION_STATE_ACTIVE);
    EXPECT_TRUE(session_get_type(sess) == SESSION_TYPE_UDP);
    EXPECT_TRUE(session_get_c2s_bytes(sess) == 74);
    EXPECT_TRUE(session_get_s2c_bytes(sess) == 0);
    EXPECT_TRUE(session_get_c2s_packets(sess) == 1);
    EXPECT_TRUE(session_get_s2c_packets(sess) == 0);
    EXPECT_TRUE(session_get_create_time(sess) != 0);
    EXPECT_TRUE(session_get_last_time(sess) != 0);
    EXPECT_TRUE(session_get_create_time(sess) == session_get_last_time(sess));
    EXPECT_TRUE(session_get0_cur_pkt(sess) == &pkt);
    EXPECT_TRUE(session_get_cur_dir(sess) == SESSION_DIR_C2S);
    EXPECT_TRUE((uint64_t)session_get0_ex_data(sess, udp_builtin_ex) == UDP_C2S_RECVED);

    // check session manager info
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_TCP, SESSION_STATE_OPENING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_TCP, SESSION_STATE_CLOSING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_TCP, SESSION_STATE_ACTIVE) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_UDP, SESSION_STATE_OPENING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_UDP, SESSION_STATE_CLOSING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_UDP, SESSION_STATE_ACTIVE) == 1);

    session_manager_dispatch(mgr, sess);
    for (int i = 0; i < 4; i++)
    {
        timestamp_update();
        session_manager_dispatch(mgr, session_manager_expire(mgr));
        sleep(1);
    }

    // check sess mgr
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_TCP, SESSION_STATE_OPENING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_TCP, SESSION_STATE_CLOSING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_TCP, SESSION_STATE_ACTIVE) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_UDP, SESSION_STATE_OPENING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_UDP, SESSION_STATE_CLOSING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_UDP, SESSION_STATE_ACTIVE) == 0);

    // destory
    session_manager_destroy(mgr);
}
#endif

#if 1
/*
 * packet: udp s2c packet
 *
 * note: the udp s2c packet can trigger a change in session status from INIT to ACTIVE
 *       trigger OPENING and ACTIVE event
 */
TEST(SESSION_MANAGER, INIT_TO_ACTIVE_BY_UDP_S2C)
{
    char buffer[1024];
    uint64_t max_session_num = 16;
    struct packet pkt;
    struct session *sess = NULL;
    struct session_manager *mgr = NULL;

    timestamp_update();
    plugin_init();

    mgr = session_manager_create(max_session_num);
    EXPECT_TRUE(mgr != NULL);
    session_manager_set_session_eventcb(mgr, plugin_dispatch, (void *)plugin_ctx);
    session_manager_set_timeout_toclosing(mgr, 1000);
    session_manager_set_timeout_toclosed(mgr, 2000);

    packet_parse(&pkt, (const char *)udp_pkt2_dns_resp, sizeof(udp_pkt2_dns_resp));
    sess = session_manager_update(mgr, &pkt);
    EXPECT_TRUE(sess);

    // check session info
    EXPECT_TRUE(session_get_id(sess) == 0);
    memset(buffer, 0, sizeof(buffer));
    tuple6_tostring(session_get0_tuple6(sess), buffer, sizeof(buffer));
    EXPECT_STREQ(buffer, "121.14.154.93:53 -> 192.168.38.105:61099, proto: 17, zone: 0");
    EXPECT_TRUE(session_get_tuple6_dir(sess) == SESSION_DIR_S2C);
    EXPECT_TRUE(session_get_state(sess) == SESSION_STATE_ACTIVE);
    EXPECT_TRUE(session_get_type(sess) == SESSION_TYPE_UDP);
    EXPECT_TRUE(session_get_c2s_bytes(sess) == 0);
    EXPECT_TRUE(session_get_s2c_bytes(sess) == 550);
    EXPECT_TRUE(session_get_c2s_packets(sess) == 0);
    EXPECT_TRUE(session_get_s2c_packets(sess) == 1);
    EXPECT_TRUE(session_get_create_time(sess) != 0);
    EXPECT_TRUE(session_get_last_time(sess) != 0);
    EXPECT_TRUE(session_get_create_time(sess) == session_get_last_time(sess));
    EXPECT_TRUE(session_get0_cur_pkt(sess) == &pkt);
    EXPECT_TRUE(session_get_cur_dir(sess) == SESSION_DIR_S2C);
    EXPECT_TRUE((uint64_t)session_get0_ex_data(sess, udp_builtin_ex) == UDP_S2C_RECVED);

    // check session manager info
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_TCP, SESSION_STATE_OPENING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_TCP, SESSION_STATE_CLOSING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_TCP, SESSION_STATE_ACTIVE) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_UDP, SESSION_STATE_OPENING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_UDP, SESSION_STATE_CLOSING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_UDP, SESSION_STATE_ACTIVE) == 1);

    session_manager_dispatch(mgr, sess);
    for (int i = 0; i < 4; i++)
    {
        timestamp_update();
        session_manager_dispatch(mgr, session_manager_expire(mgr));
        sleep(1);
    }

    // check sess mgr
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_TCP, SESSION_STATE_OPENING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_TCP, SESSION_STATE_CLOSING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_TCP, SESSION_STATE_ACTIVE) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_UDP, SESSION_STATE_OPENING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_UDP, SESSION_STATE_CLOSING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_UDP, SESSION_STATE_ACTIVE) == 0);

    // destory
    session_manager_destroy(mgr);
}
#endif

/******************************************************************************
 * test case: OPENING -> ACTIVE
 ******************************************************************************/

#if 1
/*
 * packet: tcp syn packet && tcp c2s payload packet
 *
 *
 * note: the syn packet can trigger a change in session status from INIT to OPENING
 *       only trigger OPENING event
 * note: the tcp c2s packet can trigger a change in session status from OPENING to ACTIVE
 *       trigger OPENING and ACTIVE event
 */
TEST(SESSION_MANAGER, OPENING_TO_ACTIVE_BY_SYN_AND_C2S_PAYLOAD)
{
    char buffer[1024];
    uint64_t max_session_num = 16;
    struct packet pkt;
    struct session *sess = NULL;
    struct session_manager *mgr = NULL;

    timestamp_update();
    plugin_init();

    mgr = session_manager_create(max_session_num);
    EXPECT_TRUE(mgr != NULL);
    session_manager_set_session_eventcb(mgr, plugin_dispatch, (void *)plugin_ctx);
    session_manager_set_timeout_toclosing(mgr, 1000);
    session_manager_set_timeout_toclosed(mgr, 2000);

    /**************************************************************************
     * syn packet
     **************************************************************************/

    packet_parse(&pkt, (const char *)tcp_pkt1_c2s_syn, sizeof(tcp_pkt1_c2s_syn));
    sess = session_manager_update(mgr, &pkt);
    EXPECT_TRUE(sess);

    // check session info
    EXPECT_TRUE(session_get_id(sess) == 0);
    memset(buffer, 0, sizeof(buffer));
    tuple6_tostring(session_get0_tuple6(sess), buffer, sizeof(buffer));
    EXPECT_STREQ(buffer, "192.168.38.105:60111 -> 93.184.216.34:80, proto: 6, zone: 0");
    EXPECT_TRUE(session_get_tuple6_dir(sess) == SESSION_DIR_C2S);
    EXPECT_TRUE(session_get_state(sess) == SESSION_STATE_OPENING);
    EXPECT_TRUE(session_get_type(sess) == SESSION_TYPE_TCP);
    EXPECT_TRUE(session_get_c2s_bytes(sess) == 78);
    EXPECT_TRUE(session_get_s2c_bytes(sess) == 0);
    EXPECT_TRUE(session_get_c2s_packets(sess) == 1);
    EXPECT_TRUE(session_get_s2c_packets(sess) == 0);
    EXPECT_TRUE(session_get_create_time(sess) != 0);
    EXPECT_TRUE(session_get_last_time(sess) != 0);
    EXPECT_TRUE(session_get_create_time(sess) == session_get_last_time(sess));
    EXPECT_TRUE(session_get0_cur_pkt(sess) == &pkt);
    EXPECT_TRUE(session_get_cur_dir(sess) == SESSION_DIR_C2S);
    EXPECT_TRUE((uint64_t)session_get0_ex_data(sess, tcp_builtin_ex) == TCP_SYN_RECVED);

    // check session manager info
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_TCP, SESSION_STATE_OPENING) == 1);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_TCP, SESSION_STATE_CLOSING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_TCP, SESSION_STATE_ACTIVE) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_UDP, SESSION_STATE_OPENING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_UDP, SESSION_STATE_CLOSING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_UDP, SESSION_STATE_ACTIVE) == 0);

    printf("\n===> Atfer SYN Packet <=== \n\n");
    session_manager_dispatch(mgr, sess);

    /**************************************************************************
     * c2s payload packet
     **************************************************************************/

    packet_parse(&pkt, (const char *)tcp_pkt4_c2s_http_req, sizeof(tcp_pkt4_c2s_http_req));
    sess = session_manager_update(mgr, &pkt);
    EXPECT_TRUE(sess);

    // check session info
    EXPECT_TRUE(session_get_id(sess) == 0);
    memset(buffer, 0, sizeof(buffer));
    tuple6_tostring(session_get0_tuple6(sess), buffer, sizeof(buffer));
    EXPECT_STREQ(buffer, "192.168.38.105:60111 -> 93.184.216.34:80, proto: 6, zone: 0");
    EXPECT_TRUE(session_get_tuple6_dir(sess) == SESSION_DIR_C2S);
    EXPECT_TRUE(session_get_state(sess) == SESSION_STATE_ACTIVE);
    EXPECT_TRUE(session_get_type(sess) == SESSION_TYPE_TCP);
    EXPECT_TRUE(session_get_c2s_bytes(sess) == 78 + 145);
    EXPECT_TRUE(session_get_s2c_bytes(sess) == 0);
    EXPECT_TRUE(session_get_c2s_packets(sess) == 1 + 1);
    EXPECT_TRUE(session_get_s2c_packets(sess) == 0);
    EXPECT_TRUE(session_get_create_time(sess) != 0);
    EXPECT_TRUE(session_get_last_time(sess) != 0);
    EXPECT_TRUE(session_get_create_time(sess) == session_get_last_time(sess));
    EXPECT_TRUE(session_get0_cur_pkt(sess) == &pkt);
    EXPECT_TRUE(session_get_cur_dir(sess) == SESSION_DIR_C2S);
    EXPECT_TRUE((uint64_t)session_get0_ex_data(sess, tcp_builtin_ex) == (TCP_SYN_RECVED | TCP_C2S_PAYLOAD_RECVED));

    // check session manager info
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_TCP, SESSION_STATE_OPENING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_TCP, SESSION_STATE_CLOSING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_TCP, SESSION_STATE_ACTIVE) == 1);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_UDP, SESSION_STATE_OPENING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_UDP, SESSION_STATE_CLOSING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_UDP, SESSION_STATE_ACTIVE) == 0);

    printf("\n===> Atfer C2S Payload Packet <=== \n\n");
    session_manager_dispatch(mgr, sess);

    /**************************************************************************
     * timeout
     **************************************************************************/

    printf("\n===> Atfer timeout <=== \n\n");
    for (int i = 0; i < 4; i++)
    {
        timestamp_update();
        session_manager_dispatch(mgr, session_manager_expire(mgr));
        sleep(1);
    }

    // check sess mgr
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_TCP, SESSION_STATE_OPENING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_TCP, SESSION_STATE_CLOSING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_TCP, SESSION_STATE_ACTIVE) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_UDP, SESSION_STATE_OPENING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_UDP, SESSION_STATE_CLOSING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_UDP, SESSION_STATE_ACTIVE) == 0);

    // destory
    session_manager_destroy(mgr);
}
#endif

#if 1
/*
 * packet: tcp syn packet && tcp s2c payload packet
 *
 *
 * note: the syn packet can trigger a change in session status from INIT to OPENING
 *       only trigger OPENING event
 * note: the tcp s2c packet can trigger a change in session status from OPENING to ACTIVE
 *       trigger OPENING and ACTIVE event
 */
TEST(SESSION_MANAGER, OPENING_TO_ACTIVE_BY_SYN_AND_S2C_PAYLOAD)
{
    char buffer[1024];
    uint64_t max_session_num = 16;
    struct packet pkt;
    struct session *sess = NULL;
    struct session_manager *mgr = NULL;

    timestamp_update();
    plugin_init();

    mgr = session_manager_create(max_session_num);
    EXPECT_TRUE(mgr != NULL);
    session_manager_set_session_eventcb(mgr, plugin_dispatch, (void *)plugin_ctx);
    session_manager_set_timeout_toclosing(mgr, 1000);
    session_manager_set_timeout_toclosed(mgr, 2000);

    /**************************************************************************
     * syn packet
     **************************************************************************/

    packet_parse(&pkt, (const char *)tcp_pkt1_c2s_syn, sizeof(tcp_pkt1_c2s_syn));
    sess = session_manager_update(mgr, &pkt);
    EXPECT_TRUE(sess);

    // check session info
    EXPECT_TRUE(session_get_id(sess) == 0);
    memset(buffer, 0, sizeof(buffer));
    tuple6_tostring(session_get0_tuple6(sess), buffer, sizeof(buffer));
    EXPECT_STREQ(buffer, "192.168.38.105:60111 -> 93.184.216.34:80, proto: 6, zone: 0");
    EXPECT_TRUE(session_get_tuple6_dir(sess) == SESSION_DIR_C2S);
    EXPECT_TRUE(session_get_state(sess) == SESSION_STATE_OPENING);
    EXPECT_TRUE(session_get_type(sess) == SESSION_TYPE_TCP);
    EXPECT_TRUE(session_get_c2s_bytes(sess) == 78);
    EXPECT_TRUE(session_get_s2c_bytes(sess) == 0);
    EXPECT_TRUE(session_get_c2s_packets(sess) == 1);
    EXPECT_TRUE(session_get_s2c_packets(sess) == 0);
    EXPECT_TRUE(session_get_create_time(sess) != 0);
    EXPECT_TRUE(session_get_last_time(sess) != 0);
    EXPECT_TRUE(session_get_create_time(sess) == session_get_last_time(sess));
    EXPECT_TRUE(session_get0_cur_pkt(sess) == &pkt);
    EXPECT_TRUE(session_get_cur_dir(sess) == SESSION_DIR_C2S);
    EXPECT_TRUE((uint64_t)session_get0_ex_data(sess, tcp_builtin_ex) == TCP_SYN_RECVED);

    // check session manager info
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_TCP, SESSION_STATE_OPENING) == 1);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_TCP, SESSION_STATE_CLOSING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_TCP, SESSION_STATE_ACTIVE) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_UDP, SESSION_STATE_OPENING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_UDP, SESSION_STATE_CLOSING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_UDP, SESSION_STATE_ACTIVE) == 0);

    printf("\n===> Atfer SYN Packet <=== \n\n");
    session_manager_dispatch(mgr, sess);

    /**************************************************************************
     * s2c payload packet
     **************************************************************************/

    packet_parse(&pkt, (const char *)tcp_pkt6_s2c_http_resq_1, sizeof(tcp_pkt6_s2c_http_resq_1));
    sess = session_manager_update(mgr, &pkt);
    EXPECT_TRUE(sess);

    // check session info
    EXPECT_TRUE(session_get_id(sess) == 0);
    memset(buffer, 0, sizeof(buffer));
    tuple6_tostring(session_get0_tuple6(sess), buffer, sizeof(buffer));
    EXPECT_STREQ(buffer, "192.168.38.105:60111 -> 93.184.216.34:80, proto: 6, zone: 0");
    EXPECT_TRUE(session_get_tuple6_dir(sess) == SESSION_DIR_C2S);
    EXPECT_TRUE(session_get_state(sess) == SESSION_STATE_ACTIVE);
    EXPECT_TRUE(session_get_type(sess) == SESSION_TYPE_TCP);
    EXPECT_TRUE(session_get_c2s_bytes(sess) == 78);
    EXPECT_TRUE(session_get_s2c_bytes(sess) == 1354);
    EXPECT_TRUE(session_get_c2s_packets(sess) == 1);
    EXPECT_TRUE(session_get_s2c_packets(sess) == 1);
    EXPECT_TRUE(session_get_create_time(sess) != 0);
    EXPECT_TRUE(session_get_last_time(sess) != 0);
    EXPECT_TRUE(session_get_create_time(sess) == session_get_last_time(sess));
    EXPECT_TRUE(session_get0_cur_pkt(sess) == &pkt);
    EXPECT_TRUE(session_get_cur_dir(sess) == SESSION_DIR_S2C);
    EXPECT_TRUE((uint64_t)session_get0_ex_data(sess, tcp_builtin_ex) == (TCP_SYN_RECVED | TCP_S2C_PAYLOAD_RECVED));

    // check session manager info
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_TCP, SESSION_STATE_OPENING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_TCP, SESSION_STATE_CLOSING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_TCP, SESSION_STATE_ACTIVE) == 1);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_UDP, SESSION_STATE_OPENING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_UDP, SESSION_STATE_CLOSING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_UDP, SESSION_STATE_ACTIVE) == 0);

    printf("\n===> Atfer C2S Payload Packet <=== \n\n");
    session_manager_dispatch(mgr, sess);

    /**************************************************************************
     * timeout
     **************************************************************************/

    printf("\n===> Atfer timeout <=== \n\n");
    for (int i = 0; i < 4; i++)
    {
        timestamp_update();
        session_manager_dispatch(mgr, session_manager_expire(mgr));
        sleep(1);
    }
    // check sess mgr
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_TCP, SESSION_STATE_OPENING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_TCP, SESSION_STATE_CLOSING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_TCP, SESSION_STATE_ACTIVE) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_UDP, SESSION_STATE_OPENING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_UDP, SESSION_STATE_CLOSING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_UDP, SESSION_STATE_ACTIVE) == 0);

    // destory
    session_manager_destroy(mgr);
}
#endif

#if 1
/*
 * packet: tcp synack packet && tcp c2s payload packet
 *
 * note: the synack packet can trigger a change in session status from INIT to OPENING
 *       only trigger OPENING event
 * note: the tcp c2s packet can trigger a change in session status from OPENING to ACTIVE
 *       trigger OPENING and ACTIVE event
 */
TEST(SESSION_MANAGER, OPENING_TO_ACTIVE_BY_SYNACK_AND_C2S_PAYLOAD)
{
    char buffer[1024];
    uint64_t max_session_num = 16;
    struct packet pkt;
    struct session *sess = NULL;
    struct session_manager *mgr = NULL;

    timestamp_update();
    plugin_init();

    mgr = session_manager_create(max_session_num);
    EXPECT_TRUE(mgr != NULL);
    session_manager_set_session_eventcb(mgr, plugin_dispatch, (void *)plugin_ctx);
    session_manager_set_timeout_toclosing(mgr, 1000);
    session_manager_set_timeout_toclosed(mgr, 2000);

    /**************************************************************************
     * synack packet
     **************************************************************************/

    packet_parse(&pkt, (const char *)tcp_pkt2_s2c_syn_ack, sizeof(tcp_pkt2_s2c_syn_ack));
    sess = session_manager_update(mgr, &pkt);
    EXPECT_TRUE(sess);

    // check session info
    EXPECT_TRUE(session_get_id(sess) == 0);
    memset(buffer, 0, sizeof(buffer));
    tuple6_tostring(session_get0_tuple6(sess), buffer, sizeof(buffer));
    EXPECT_STREQ(buffer, "93.184.216.34:80 -> 192.168.38.105:60111, proto: 6, zone: 0");
    EXPECT_TRUE(session_get_tuple6_dir(sess) == SESSION_DIR_S2C);
    EXPECT_TRUE(session_get_state(sess) == SESSION_STATE_OPENING);
    EXPECT_TRUE(session_get_type(sess) == SESSION_TYPE_TCP);
    EXPECT_TRUE(session_get_c2s_bytes(sess) == 0);
    EXPECT_TRUE(session_get_s2c_bytes(sess) == 74);
    EXPECT_TRUE(session_get_c2s_packets(sess) == 0);
    EXPECT_TRUE(session_get_s2c_packets(sess) == 1);
    EXPECT_TRUE(session_get_create_time(sess) != 0);
    EXPECT_TRUE(session_get_last_time(sess) != 0);
    EXPECT_TRUE(session_get_create_time(sess) == session_get_last_time(sess));
    EXPECT_TRUE(session_get0_cur_pkt(sess) == &pkt);
    EXPECT_TRUE(session_get_cur_dir(sess) == SESSION_DIR_S2C);
    EXPECT_TRUE((uint64_t)session_get0_ex_data(sess, tcp_builtin_ex) == TCP_SYNACK_RECVED);

    // check session manager info
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_TCP, SESSION_STATE_OPENING) == 1);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_TCP, SESSION_STATE_CLOSING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_TCP, SESSION_STATE_ACTIVE) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_UDP, SESSION_STATE_OPENING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_UDP, SESSION_STATE_CLOSING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_UDP, SESSION_STATE_ACTIVE) == 0);

    printf("\n===> Atfer SYNACK Packet <=== \n\n");
    session_manager_dispatch(mgr, sess);

    /**************************************************************************
     * c2s payload packet
     **************************************************************************/

    packet_parse(&pkt, (const char *)tcp_pkt4_c2s_http_req, sizeof(tcp_pkt4_c2s_http_req));
    sess = session_manager_update(mgr, &pkt);
    EXPECT_TRUE(sess);

    // check session info
    EXPECT_TRUE(session_get_id(sess) == 0);
    memset(buffer, 0, sizeof(buffer));
    tuple6_tostring(session_get0_tuple6(sess), buffer, sizeof(buffer));
    EXPECT_STREQ(buffer, "93.184.216.34:80 -> 192.168.38.105:60111, proto: 6, zone: 0");
    EXPECT_TRUE(session_get_tuple6_dir(sess) == SESSION_DIR_S2C);
    EXPECT_TRUE(session_get_state(sess) == SESSION_STATE_ACTIVE);
    EXPECT_TRUE(session_get_type(sess) == SESSION_TYPE_TCP);
    EXPECT_TRUE(session_get_c2s_bytes(sess) == 145);
    EXPECT_TRUE(session_get_s2c_bytes(sess) == 74);
    EXPECT_TRUE(session_get_c2s_packets(sess) == 1);
    EXPECT_TRUE(session_get_s2c_packets(sess) == 1);
    EXPECT_TRUE(session_get_create_time(sess) != 0);
    EXPECT_TRUE(session_get_last_time(sess) != 0);
    EXPECT_TRUE(session_get_create_time(sess) == session_get_last_time(sess));
    EXPECT_TRUE(session_get0_cur_pkt(sess) == &pkt);
    EXPECT_TRUE(session_get_cur_dir(sess) == SESSION_DIR_C2S);
    EXPECT_TRUE((uint64_t)session_get0_ex_data(sess, tcp_builtin_ex) == (TCP_SYNACK_RECVED | TCP_C2S_PAYLOAD_RECVED));

    // check session manager info
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_TCP, SESSION_STATE_OPENING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_TCP, SESSION_STATE_CLOSING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_TCP, SESSION_STATE_ACTIVE) == 1);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_UDP, SESSION_STATE_OPENING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_UDP, SESSION_STATE_CLOSING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_UDP, SESSION_STATE_ACTIVE) == 0);

    printf("\n===> Atfer C2S Payload Packet <=== \n\n");
    session_manager_dispatch(mgr, sess);

    /**************************************************************************
     * timeout
     **************************************************************************/

    printf("\n===> Atfer timeout <=== \n\n");
    for (int i = 0; i < 4; i++)
    {
        timestamp_update();
        session_manager_dispatch(mgr, session_manager_expire(mgr));
        sleep(1);
    }

    // check sess mgr
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_TCP, SESSION_STATE_OPENING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_TCP, SESSION_STATE_CLOSING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_TCP, SESSION_STATE_ACTIVE) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_UDP, SESSION_STATE_OPENING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_UDP, SESSION_STATE_CLOSING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_UDP, SESSION_STATE_ACTIVE) == 0);

    // destory
    session_manager_destroy(mgr);
}
#endif

#if 1
/*
 * packet: tcp synack packet && tcp s2c payload packet
 *
 * note: the synack packet can trigger a change in session status from INIT to OPENING
 *       only trigger OPENING event
 * note: the tcp s2c packet can trigger a change in session status from OPENING to ACTIVE
 *       trigger OPENING and ACTIVE event
 */
TEST(SESSION_MANAGER, OPENING_TO_ACTIVE_BY_SYNACK_AND_S2C_PAYLOAD)
{
    char buffer[1024];
    uint64_t max_session_num = 16;
    struct packet pkt;
    struct session *sess = NULL;
    struct session_manager *mgr = NULL;

    timestamp_update();
    plugin_init();

    mgr = session_manager_create(max_session_num);
    EXPECT_TRUE(mgr != NULL);
    session_manager_set_session_eventcb(mgr, plugin_dispatch, (void *)plugin_ctx);
    session_manager_set_timeout_toclosing(mgr, 1000);
    session_manager_set_timeout_toclosed(mgr, 2000);

    /**************************************************************************
     * synack packet
     **************************************************************************/

    packet_parse(&pkt, (const char *)tcp_pkt2_s2c_syn_ack, sizeof(tcp_pkt2_s2c_syn_ack));
    sess = session_manager_update(mgr, &pkt);
    EXPECT_TRUE(sess);

    // check session info
    EXPECT_TRUE(session_get_id(sess) == 0);
    memset(buffer, 0, sizeof(buffer));
    tuple6_tostring(session_get0_tuple6(sess), buffer, sizeof(buffer));
    EXPECT_STREQ(buffer, "93.184.216.34:80 -> 192.168.38.105:60111, proto: 6, zone: 0");
    EXPECT_TRUE(session_get_tuple6_dir(sess) == SESSION_DIR_S2C);
    EXPECT_TRUE(session_get_state(sess) == SESSION_STATE_OPENING);
    EXPECT_TRUE(session_get_type(sess) == SESSION_TYPE_TCP);
    EXPECT_TRUE(session_get_c2s_bytes(sess) == 0);
    EXPECT_TRUE(session_get_s2c_bytes(sess) == 74);
    EXPECT_TRUE(session_get_c2s_packets(sess) == 0);
    EXPECT_TRUE(session_get_s2c_packets(sess) == 1);
    EXPECT_TRUE(session_get_create_time(sess) != 0);
    EXPECT_TRUE(session_get_last_time(sess) != 0);
    EXPECT_TRUE(session_get_create_time(sess) == session_get_last_time(sess));
    EXPECT_TRUE(session_get0_cur_pkt(sess) == &pkt);
    EXPECT_TRUE(session_get_cur_dir(sess) == SESSION_DIR_S2C);
    EXPECT_TRUE((uint64_t)session_get0_ex_data(sess, tcp_builtin_ex) == TCP_SYNACK_RECVED);

    // check session manager info
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_TCP, SESSION_STATE_OPENING) == 1);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_TCP, SESSION_STATE_CLOSING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_TCP, SESSION_STATE_ACTIVE) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_UDP, SESSION_STATE_OPENING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_UDP, SESSION_STATE_CLOSING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_UDP, SESSION_STATE_ACTIVE) == 0);

    printf("\n===> Atfer SYNACK Packet <=== \n\n");
    session_manager_dispatch(mgr, sess);

    /**************************************************************************
     * s2c payload packet
     **************************************************************************/

    packet_parse(&pkt, (const char *)tcp_pkt6_s2c_http_resq_1, sizeof(tcp_pkt6_s2c_http_resq_1));
    sess = session_manager_update(mgr, &pkt);
    EXPECT_TRUE(sess);

    // check session info
    EXPECT_TRUE(session_get_id(sess) == 0);
    memset(buffer, 0, sizeof(buffer));
    tuple6_tostring(session_get0_tuple6(sess), buffer, sizeof(buffer));
    EXPECT_STREQ(buffer, "93.184.216.34:80 -> 192.168.38.105:60111, proto: 6, zone: 0");
    EXPECT_TRUE(session_get_tuple6_dir(sess) == SESSION_DIR_S2C);
    EXPECT_TRUE(session_get_state(sess) == SESSION_STATE_ACTIVE);
    EXPECT_TRUE(session_get_type(sess) == SESSION_TYPE_TCP);
    EXPECT_TRUE(session_get_c2s_bytes(sess) == 0);
    EXPECT_TRUE(session_get_s2c_bytes(sess) == 74 + 1354);
    EXPECT_TRUE(session_get_c2s_packets(sess) == 0);
    EXPECT_TRUE(session_get_s2c_packets(sess) == 1 + 1);
    EXPECT_TRUE(session_get_create_time(sess) != 0);
    EXPECT_TRUE(session_get_last_time(sess) != 0);
    EXPECT_TRUE(session_get_create_time(sess) == session_get_last_time(sess));
    EXPECT_TRUE(session_get0_cur_pkt(sess) == &pkt);
    EXPECT_TRUE(session_get_cur_dir(sess) == SESSION_DIR_S2C);
    EXPECT_TRUE((uint64_t)session_get0_ex_data(sess, tcp_builtin_ex) == (TCP_SYNACK_RECVED | TCP_S2C_PAYLOAD_RECVED));

    // check session manager info
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_TCP, SESSION_STATE_OPENING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_TCP, SESSION_STATE_CLOSING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_TCP, SESSION_STATE_ACTIVE) == 1);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_UDP, SESSION_STATE_OPENING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_UDP, SESSION_STATE_CLOSING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_UDP, SESSION_STATE_ACTIVE) == 0);

    printf("\n===> Atfer S2C Payload Packet <=== \n\n");
    session_manager_dispatch(mgr, sess);

    /**************************************************************************
     * timeout
     **************************************************************************/

    printf("\n===> Atfer timeout <=== \n\n");
    for (int i = 0; i < 4; i++)
    {
        timestamp_update();
        session_manager_dispatch(mgr, session_manager_expire(mgr));
        sleep(1);
    }

    // check sess mgr
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_TCP, SESSION_STATE_OPENING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_TCP, SESSION_STATE_CLOSING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_TCP, SESSION_STATE_ACTIVE) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_UDP, SESSION_STATE_OPENING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_UDP, SESSION_STATE_CLOSING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_UDP, SESSION_STATE_ACTIVE) == 0);

    // destory
    session_manager_destroy(mgr);
}
#endif

#if 1
/*
 * packet: tcp syn packet && tcp synack packet && tcp ack packet && tcp c2s payload packet
 *
 * note: the syn packet can trigger a change in session status from INIT to OPENING
 *       only trigger OPENING event
 * note: the synack packet still keep session status OPENING
 *       will not trigger OPENING event
 * note: the ack packet still keep session status OPENING
 *       will not trigger OPENING event
 * note: the tcp c2s packet can trigger a change in session status from OPENING to ACTIVE
 *       trigger ACTIVE event
 */
// SYN && SYNACK && ACK && C2S PAYLOAY
TEST(SESSION_MANAGER, OPENING_TO_ACTIVE_BY_SYN_AND_SYNACK_AND_ACK_AND_C2S_PAYLOAD)
{
    char buffer[1024];
    uint64_t max_session_num = 16;
    struct packet pkt;
    struct session *sess = NULL;
    struct session_manager *mgr = NULL;

    timestamp_update();
    plugin_init();

    mgr = session_manager_create(max_session_num);
    EXPECT_TRUE(mgr != NULL);
    session_manager_set_session_eventcb(mgr, plugin_dispatch, (void *)plugin_ctx);
    session_manager_set_timeout_toclosing(mgr, 1000);
    session_manager_set_timeout_toclosed(mgr, 2000);

    /**************************************************************************
     * syn packet
     **************************************************************************/

    packet_parse(&pkt, (const char *)tcp_pkt1_c2s_syn, sizeof(tcp_pkt1_c2s_syn));
    sess = session_manager_update(mgr, &pkt);
    EXPECT_TRUE(sess);

    // check session info
    EXPECT_TRUE(session_get_id(sess) == 0);
    memset(buffer, 0, sizeof(buffer));
    tuple6_tostring(session_get0_tuple6(sess), buffer, sizeof(buffer));
    EXPECT_STREQ(buffer, "192.168.38.105:60111 -> 93.184.216.34:80, proto: 6, zone: 0");
    EXPECT_TRUE(session_get_tuple6_dir(sess) == SESSION_DIR_C2S);
    EXPECT_TRUE(session_get_state(sess) == SESSION_STATE_OPENING);
    EXPECT_TRUE(session_get_type(sess) == SESSION_TYPE_TCP);
    EXPECT_TRUE(session_get_c2s_bytes(sess) == 78);
    EXPECT_TRUE(session_get_s2c_bytes(sess) == 0);
    EXPECT_TRUE(session_get_c2s_packets(sess) == 1);
    EXPECT_TRUE(session_get_s2c_packets(sess) == 0);
    EXPECT_TRUE(session_get_create_time(sess) != 0);
    EXPECT_TRUE(session_get_last_time(sess) != 0);
    EXPECT_TRUE(session_get_create_time(sess) == session_get_last_time(sess));
    EXPECT_TRUE(session_get0_cur_pkt(sess) == &pkt);
    EXPECT_TRUE(session_get_cur_dir(sess) == SESSION_DIR_C2S);
    EXPECT_TRUE((uint64_t)session_get0_ex_data(sess, tcp_builtin_ex) == TCP_SYN_RECVED);

    // check session manager info
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_TCP, SESSION_STATE_OPENING) == 1);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_TCP, SESSION_STATE_CLOSING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_TCP, SESSION_STATE_ACTIVE) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_UDP, SESSION_STATE_OPENING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_UDP, SESSION_STATE_CLOSING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_UDP, SESSION_STATE_ACTIVE) == 0);

    printf("\n===> Atfer SYN Packet <=== \n\n");
    session_manager_dispatch(mgr, sess);

    /**************************************************************************
     * synack packet
     **************************************************************************/

    packet_parse(&pkt, (const char *)tcp_pkt2_s2c_syn_ack, sizeof(tcp_pkt2_s2c_syn_ack));
    sess = session_manager_update(mgr, &pkt);
    EXPECT_TRUE(sess);

    // check session info
    EXPECT_TRUE(session_get_id(sess) == 0);
    memset(buffer, 0, sizeof(buffer));
    tuple6_tostring(session_get0_tuple6(sess), buffer, sizeof(buffer));
    EXPECT_STREQ(buffer, "192.168.38.105:60111 -> 93.184.216.34:80, proto: 6, zone: 0");
    EXPECT_TRUE(session_get_tuple6_dir(sess) == SESSION_DIR_C2S);
    EXPECT_TRUE(session_get_state(sess) == SESSION_STATE_OPENING);
    EXPECT_TRUE(session_get_type(sess) == SESSION_TYPE_TCP);
    EXPECT_TRUE(session_get_c2s_bytes(sess) == 78);
    EXPECT_TRUE(session_get_s2c_bytes(sess) == 74);
    EXPECT_TRUE(session_get_c2s_packets(sess) == 1);
    EXPECT_TRUE(session_get_s2c_packets(sess) == 1);
    EXPECT_TRUE(session_get_create_time(sess) != 0);
    EXPECT_TRUE(session_get_last_time(sess) != 0);
    EXPECT_TRUE(session_get_create_time(sess) == session_get_last_time(sess));
    EXPECT_TRUE(session_get0_cur_pkt(sess) == &pkt);
    EXPECT_TRUE(session_get_cur_dir(sess) == SESSION_DIR_S2C);
    EXPECT_TRUE((uint64_t)session_get0_ex_data(sess, tcp_builtin_ex) == (TCP_SYN_RECVED | TCP_SYNACK_RECVED));

    // check session manager info
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_TCP, SESSION_STATE_OPENING) == 1);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_TCP, SESSION_STATE_CLOSING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_TCP, SESSION_STATE_ACTIVE) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_UDP, SESSION_STATE_OPENING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_UDP, SESSION_STATE_CLOSING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_UDP, SESSION_STATE_ACTIVE) == 0);

    printf("\n===> Atfer SYNACK Packet <=== \n\n");
    session_manager_dispatch(mgr, sess);

    /**************************************************************************
     * ack packet
     **************************************************************************/

    packet_parse(&pkt, (const char *)tcp_pkt3_c2s_ack, sizeof(tcp_pkt3_c2s_ack));
    sess = session_manager_update(mgr, &pkt);
    EXPECT_TRUE(sess);

    // check session info
    EXPECT_TRUE(session_get_id(sess) == 0);
    memset(buffer, 0, sizeof(buffer));
    tuple6_tostring(session_get0_tuple6(sess), buffer, sizeof(buffer));
    EXPECT_STREQ(buffer, "192.168.38.105:60111 -> 93.184.216.34:80, proto: 6, zone: 0");
    EXPECT_TRUE(session_get_tuple6_dir(sess) == SESSION_DIR_C2S);
    EXPECT_TRUE(session_get_state(sess) == SESSION_STATE_OPENING);
    EXPECT_TRUE(session_get_type(sess) == SESSION_TYPE_TCP);
    EXPECT_TRUE(session_get_c2s_bytes(sess) == 78 + 66);
    EXPECT_TRUE(session_get_s2c_bytes(sess) == 74);
    EXPECT_TRUE(session_get_c2s_packets(sess) == 1 + 1);
    EXPECT_TRUE(session_get_s2c_packets(sess) == 1);
    EXPECT_TRUE(session_get_create_time(sess) != 0);
    EXPECT_TRUE(session_get_last_time(sess) != 0);
    EXPECT_TRUE(session_get_create_time(sess) == session_get_last_time(sess));
    EXPECT_TRUE(session_get0_cur_pkt(sess) == &pkt);
    EXPECT_TRUE(session_get_cur_dir(sess) == SESSION_DIR_C2S);
    EXPECT_TRUE((uint64_t)session_get0_ex_data(sess, tcp_builtin_ex) == (TCP_SYN_RECVED | TCP_SYNACK_RECVED));

    // check session manager info
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_TCP, SESSION_STATE_OPENING) == 1);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_TCP, SESSION_STATE_CLOSING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_TCP, SESSION_STATE_ACTIVE) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_UDP, SESSION_STATE_OPENING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_UDP, SESSION_STATE_CLOSING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_UDP, SESSION_STATE_ACTIVE) == 0);

    printf("\n===> Atfer ACK Packet <=== \n\n");
    session_manager_dispatch(mgr, sess);

    /**************************************************************************
     * c2s payload packet
     **************************************************************************/

    packet_parse(&pkt, (const char *)tcp_pkt4_c2s_http_req, sizeof(tcp_pkt4_c2s_http_req));
    sess = session_manager_update(mgr, &pkt);
    EXPECT_TRUE(sess);

    // check session info
    EXPECT_TRUE(session_get_id(sess) == 0);
    memset(buffer, 0, sizeof(buffer));
    tuple6_tostring(session_get0_tuple6(sess), buffer, sizeof(buffer));
    EXPECT_STREQ(buffer, "192.168.38.105:60111 -> 93.184.216.34:80, proto: 6, zone: 0");
    EXPECT_TRUE(session_get_tuple6_dir(sess) == SESSION_DIR_C2S);
    EXPECT_TRUE(session_get_state(sess) == SESSION_STATE_ACTIVE);
    EXPECT_TRUE(session_get_type(sess) == SESSION_TYPE_TCP);
    EXPECT_TRUE(session_get_c2s_bytes(sess) == 78 + 66 + 145);
    EXPECT_TRUE(session_get_s2c_bytes(sess) == 74);
    EXPECT_TRUE(session_get_c2s_packets(sess) == 1 + 1 + 1);
    EXPECT_TRUE(session_get_s2c_packets(sess) == 1);
    EXPECT_TRUE(session_get_create_time(sess) != 0);
    EXPECT_TRUE(session_get_last_time(sess) != 0);
    EXPECT_TRUE(session_get_create_time(sess) == session_get_last_time(sess));
    EXPECT_TRUE(session_get0_cur_pkt(sess) == &pkt);
    EXPECT_TRUE(session_get_cur_dir(sess) == SESSION_DIR_C2S);
    EXPECT_TRUE((uint64_t)session_get0_ex_data(sess, tcp_builtin_ex) == (TCP_SYN_RECVED | TCP_SYNACK_RECVED | TCP_C2S_PAYLOAD_RECVED));

    // check session manager info
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_TCP, SESSION_STATE_OPENING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_TCP, SESSION_STATE_CLOSING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_TCP, SESSION_STATE_ACTIVE) == 1);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_UDP, SESSION_STATE_OPENING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_UDP, SESSION_STATE_CLOSING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_UDP, SESSION_STATE_ACTIVE) == 0);

    printf("\n===> Atfer C2S TCP Payload Packet <=== \n\n");
    session_manager_dispatch(mgr, sess);

    /**************************************************************************
     * timeout
     **************************************************************************/

    printf("\n===> Atfer timeout <=== \n\n");
    for (int i = 0; i < 4; i++)
    {
        timestamp_update();
        session_manager_dispatch(mgr, session_manager_expire(mgr));
        sleep(1);
    }
    // check sess mgr
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_TCP, SESSION_STATE_OPENING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_TCP, SESSION_STATE_CLOSING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_TCP, SESSION_STATE_ACTIVE) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_UDP, SESSION_STATE_OPENING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_UDP, SESSION_STATE_CLOSING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_UDP, SESSION_STATE_ACTIVE) == 0);

    // destory
    session_manager_destroy(mgr);
}
#endif

/******************************************************************************
 * test case: ACTIVE -> CLOSING
 ******************************************************************************/

#if 1
TEST(SESSION_MANAGER, ACTIVE_TO_CLOSING_BY_2_TCP_FINS)
{
    // have test on TCP_FULL_STREAM
}
#endif

TEST(SESSION_MANAGER, ACTIVE_TO_CLOSING_BY_TCP_C2S_RST)
{
    // TODO
}

TEST(SESSION_MANAGER, ACTIVE_TO_CLOSING_BY_TCP_S2C_RST)
{
    // TODO
}

#if 1
TEST(SESSION_MANAGER, ACTIVE_TO_CLOSING_BY_TCP_TIMEOUT)
{
    // have test on above(when timeout)
}
#endif

#if 1
TEST(SESSION_MANAGER, ACTIVE_TO_CLOSING_BY_UDP_TIMEOUT)
{
    // have test on INIT_TO_ACTIVE_BY_UDP_C2S or INIT_TO_ACTIVE_BY_UDP_S2C
}
#endif

/******************************************************************************
 * test case: OPENING -> CLOSING
 ******************************************************************************/

#if 1
TEST(SESSION_MANAGER, OPENING_TO_CLOSING_BY_TCP_TIMEOUT)
{
    // have test on INIT_TO_OPENING_BY_SYN or INIT_TO_OPENING_BY_SYNACK
}
#endif

/******************************************************************************
 * test case: CLOSING -> CLOSED
 ******************************************************************************/

#if 1
TEST(SESSION_MANAGER, CLOSING_TO_CLOSED_BY_TCP_TIMEOUT)
{
    // have test on above(when timeout)
}
#endif

#if 1
TEST(SESSION_MANAGER, CLOSING_TO_CLOSED_BY_UDP_TIMEOUT)
{
    // have test on above(when timeout)
}
#endif

/******************************************************************************
 * test case: other
 ******************************************************************************/

TEST(SESSION_MANAGER, TABLE_FULL_DISCARD)
{
    // TODO
}

#if 1
/*
 * packet: tcp syn packet
 *         tcp synack packet
 *         tcp ack packet
 *         tcp c2s http req packet
 *         tcp s2c ack packet
 *         tcp s2c http resq packet1
 *         tcp s2c http resq packet2
 *         tcp c2s ack packet
 *         tcp c2s fin packet
 *         tcp s2c fin packet
 *         tcp c2s ack packet
 *
 * note: the syn packet can trigger a change in session status from INIT to OPENING
 *       trigger OPENING event
 * note: the synack packet still keep session status OPENING
 *       will not trigger event
 * note: the ack packet still keep session status OPENING
 *       will not trigger event
 * note: the tcp c2s http req packet can trigger a change in session status from OPENING to ACTIVE
 *       trigger ACTIVE event
 * note: the tcp s2c ack packet still keep session status ACTIVE
 *       trigger ACTIVE event
 * note: the tcp s2c http resq packet1 still keep session status ACTIVE
 *       trigger ACTIVE event
 * note: the tcp s2c http resq packet2 still keep session status ACTIVE
 *       trigger ACTIVE event
 * note: the tcp c2s ack packet still keep session status ACTIVE
 *       trigger ACTIVE event
 * note: the tcp c2s fin packet still keep session status ACTIVE
 *       trigger ACTIVE event
 * note: the tcp s2c fin packet can trigger a change in session status from ACTIVE to CLOSING
 *       trigger CLOSING event
 * note: the tcp c2s ack packet still keep session status CLOSING
 *       will not trigger event
 */
TEST(SESSION_MANAGER, TCP_FULL_STREAM)
{
    char buffer[1024];
    uint64_t max_session_num = 16;
    struct packet pkt;
    struct session *sess = NULL;
    struct session_manager *mgr = NULL;

    timestamp_update();
    plugin_init();

    mgr = session_manager_create(max_session_num);
    EXPECT_TRUE(mgr != NULL);
    session_manager_set_session_eventcb(mgr, plugin_dispatch, (void *)plugin_ctx);
    session_manager_set_timeout_toclosing(mgr, 1000);
    session_manager_set_timeout_toclosed(mgr, 2000);

    /**************************************************************************
     * syn packet
     **************************************************************************/

    packet_parse(&pkt, (const char *)tcp_pkt1_c2s_syn, sizeof(tcp_pkt1_c2s_syn));
    sess = session_manager_update(mgr, &pkt);
    EXPECT_TRUE(sess);

    // check session info
    EXPECT_TRUE(session_get_id(sess) == 0);
    memset(buffer, 0, sizeof(buffer));
    tuple6_tostring(session_get0_tuple6(sess), buffer, sizeof(buffer));
    EXPECT_STREQ(buffer, "192.168.38.105:60111 -> 93.184.216.34:80, proto: 6, zone: 0");
    EXPECT_TRUE(session_get_tuple6_dir(sess) == SESSION_DIR_C2S);
    EXPECT_TRUE(session_get_state(sess) == SESSION_STATE_OPENING);
    EXPECT_TRUE(session_get_type(sess) == SESSION_TYPE_TCP);
    EXPECT_TRUE(session_get_c2s_bytes(sess) == 78);
    EXPECT_TRUE(session_get_s2c_bytes(sess) == 0);
    EXPECT_TRUE(session_get_c2s_packets(sess) == 1);
    EXPECT_TRUE(session_get_s2c_packets(sess) == 0);
    EXPECT_TRUE(session_get_create_time(sess) != 0);
    EXPECT_TRUE(session_get_last_time(sess) != 0);
    EXPECT_TRUE(session_get_create_time(sess) == session_get_last_time(sess));
    EXPECT_TRUE(session_get0_cur_pkt(sess) == &pkt);
    EXPECT_TRUE(session_get_cur_dir(sess) == SESSION_DIR_C2S);
    EXPECT_TRUE((uint64_t)session_get0_ex_data(sess, tcp_builtin_ex) == TCP_SYN_RECVED);

    // check session manager info
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_TCP, SESSION_STATE_OPENING) == 1);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_TCP, SESSION_STATE_CLOSING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_TCP, SESSION_STATE_ACTIVE) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_UDP, SESSION_STATE_OPENING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_UDP, SESSION_STATE_CLOSING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_UDP, SESSION_STATE_ACTIVE) == 0);

    printf("\n===> Atfer SYN Packet <=== \n\n");
    session_manager_dispatch(mgr, sess);

    /**************************************************************************
     * synack packet
     **************************************************************************/

    packet_parse(&pkt, (const char *)tcp_pkt2_s2c_syn_ack, sizeof(tcp_pkt2_s2c_syn_ack));
    sess = session_manager_update(mgr, &pkt);
    EXPECT_TRUE(sess);

    // check session info
    EXPECT_TRUE(session_get_id(sess) == 0);
    memset(buffer, 0, sizeof(buffer));
    tuple6_tostring(session_get0_tuple6(sess), buffer, sizeof(buffer));
    EXPECT_STREQ(buffer, "192.168.38.105:60111 -> 93.184.216.34:80, proto: 6, zone: 0");
    EXPECT_TRUE(session_get_tuple6_dir(sess) == SESSION_DIR_C2S);
    EXPECT_TRUE(session_get_state(sess) == SESSION_STATE_OPENING);
    EXPECT_TRUE(session_get_type(sess) == SESSION_TYPE_TCP);
    EXPECT_TRUE(session_get_c2s_bytes(sess) == 78);
    EXPECT_TRUE(session_get_s2c_bytes(sess) == 74);
    EXPECT_TRUE(session_get_c2s_packets(sess) == 1);
    EXPECT_TRUE(session_get_s2c_packets(sess) == 1);
    EXPECT_TRUE(session_get_create_time(sess) != 0);
    EXPECT_TRUE(session_get_last_time(sess) != 0);
    EXPECT_TRUE(session_get_create_time(sess) == session_get_last_time(sess));
    EXPECT_TRUE(session_get0_cur_pkt(sess) == &pkt);
    EXPECT_TRUE(session_get_cur_dir(sess) == SESSION_DIR_S2C);
    EXPECT_TRUE((uint64_t)session_get0_ex_data(sess, tcp_builtin_ex) == (TCP_SYN_RECVED | TCP_SYNACK_RECVED));

    // check session manager info
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_TCP, SESSION_STATE_OPENING) == 1);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_TCP, SESSION_STATE_CLOSING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_TCP, SESSION_STATE_ACTIVE) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_UDP, SESSION_STATE_OPENING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_UDP, SESSION_STATE_CLOSING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_UDP, SESSION_STATE_ACTIVE) == 0);

    printf("\n===> Atfer SYNACK Packet <=== \n\n");
    session_manager_dispatch(mgr, sess);

    /**************************************************************************
     * ack packet
     **************************************************************************/

    packet_parse(&pkt, (const char *)tcp_pkt3_c2s_ack, sizeof(tcp_pkt3_c2s_ack));
    sess = session_manager_update(mgr, &pkt);
    EXPECT_TRUE(sess);

    // check session info
    EXPECT_TRUE(session_get_id(sess) == 0);
    memset(buffer, 0, sizeof(buffer));
    tuple6_tostring(session_get0_tuple6(sess), buffer, sizeof(buffer));
    EXPECT_STREQ(buffer, "192.168.38.105:60111 -> 93.184.216.34:80, proto: 6, zone: 0");
    EXPECT_TRUE(session_get_tuple6_dir(sess) == SESSION_DIR_C2S);
    EXPECT_TRUE(session_get_state(sess) == SESSION_STATE_OPENING);
    EXPECT_TRUE(session_get_type(sess) == SESSION_TYPE_TCP);
    EXPECT_TRUE(session_get_c2s_bytes(sess) == 78 + 66);
    EXPECT_TRUE(session_get_s2c_bytes(sess) == 74);
    EXPECT_TRUE(session_get_c2s_packets(sess) == 1 + 1);
    EXPECT_TRUE(session_get_s2c_packets(sess) == 1);
    EXPECT_TRUE(session_get_create_time(sess) != 0);
    EXPECT_TRUE(session_get_last_time(sess) != 0);
    EXPECT_TRUE(session_get_create_time(sess) == session_get_last_time(sess));
    EXPECT_TRUE(session_get0_cur_pkt(sess) == &pkt);
    EXPECT_TRUE(session_get_cur_dir(sess) == SESSION_DIR_C2S);
    EXPECT_TRUE((uint64_t)session_get0_ex_data(sess, tcp_builtin_ex) == (TCP_SYN_RECVED | TCP_SYNACK_RECVED));

    // check session manager info
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_TCP, SESSION_STATE_OPENING) == 1);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_TCP, SESSION_STATE_CLOSING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_TCP, SESSION_STATE_ACTIVE) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_UDP, SESSION_STATE_OPENING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_UDP, SESSION_STATE_CLOSING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_UDP, SESSION_STATE_ACTIVE) == 0);

    printf("\n===> Atfer ACK Packet <=== \n\n");
    session_manager_dispatch(mgr, sess);

    /**************************************************************************
     * c2s http req packet
     **************************************************************************/

    packet_parse(&pkt, (const char *)tcp_pkt4_c2s_http_req, sizeof(tcp_pkt4_c2s_http_req));
    sess = session_manager_update(mgr, &pkt);
    EXPECT_TRUE(sess);

    // check session info
    EXPECT_TRUE(session_get_id(sess) == 0);
    memset(buffer, 0, sizeof(buffer));
    tuple6_tostring(session_get0_tuple6(sess), buffer, sizeof(buffer));
    EXPECT_STREQ(buffer, "192.168.38.105:60111 -> 93.184.216.34:80, proto: 6, zone: 0");
    EXPECT_TRUE(session_get_tuple6_dir(sess) == SESSION_DIR_C2S);
    EXPECT_TRUE(session_get_state(sess) == SESSION_STATE_ACTIVE);
    EXPECT_TRUE(session_get_type(sess) == SESSION_TYPE_TCP);
    EXPECT_TRUE(session_get_c2s_bytes(sess) == 78 + 66 + 145);
    EXPECT_TRUE(session_get_s2c_bytes(sess) == 74);
    EXPECT_TRUE(session_get_c2s_packets(sess) == 1 + 1 + 1);
    EXPECT_TRUE(session_get_s2c_packets(sess) == 1);
    EXPECT_TRUE(session_get_create_time(sess) != 0);
    EXPECT_TRUE(session_get_last_time(sess) != 0);
    EXPECT_TRUE(session_get_create_time(sess) == session_get_last_time(sess));
    EXPECT_TRUE(session_get0_cur_pkt(sess) == &pkt);
    EXPECT_TRUE(session_get_cur_dir(sess) == SESSION_DIR_C2S);
    EXPECT_TRUE((uint64_t)session_get0_ex_data(sess, tcp_builtin_ex) == (TCP_SYN_RECVED | TCP_SYNACK_RECVED | TCP_C2S_PAYLOAD_RECVED));

    // check session manager info
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_TCP, SESSION_STATE_OPENING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_TCP, SESSION_STATE_CLOSING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_TCP, SESSION_STATE_ACTIVE) == 1);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_UDP, SESSION_STATE_OPENING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_UDP, SESSION_STATE_CLOSING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_UDP, SESSION_STATE_ACTIVE) == 0);

    printf("\n===> Atfer C2S HTTP Req Packet <=== \n\n");
    session_manager_dispatch(mgr, sess);

    /**************************************************************************
     * s2c ack packet
     **************************************************************************/

    packet_parse(&pkt, (const char *)tcp_pkt5_s2c_ack, sizeof(tcp_pkt5_s2c_ack));
    sess = session_manager_update(mgr, &pkt);
    EXPECT_TRUE(sess);

    // check session info
    EXPECT_TRUE(session_get_id(sess) == 0);
    memset(buffer, 0, sizeof(buffer));
    tuple6_tostring(session_get0_tuple6(sess), buffer, sizeof(buffer));
    EXPECT_STREQ(buffer, "192.168.38.105:60111 -> 93.184.216.34:80, proto: 6, zone: 0");
    EXPECT_TRUE(session_get_tuple6_dir(sess) == SESSION_DIR_C2S);
    EXPECT_TRUE(session_get_state(sess) == SESSION_STATE_ACTIVE);
    EXPECT_TRUE(session_get_type(sess) == SESSION_TYPE_TCP);
    EXPECT_TRUE(session_get_c2s_bytes(sess) == 78 + 66 + 145);
    EXPECT_TRUE(session_get_s2c_bytes(sess) == 74 + 66);
    EXPECT_TRUE(session_get_c2s_packets(sess) == 1 + 1 + 1);
    EXPECT_TRUE(session_get_s2c_packets(sess) == 1 + 1);
    EXPECT_TRUE(session_get_create_time(sess) != 0);
    EXPECT_TRUE(session_get_last_time(sess) != 0);
    EXPECT_TRUE(session_get_create_time(sess) == session_get_last_time(sess));
    EXPECT_TRUE(session_get0_cur_pkt(sess) == &pkt);
    EXPECT_TRUE(session_get_cur_dir(sess) == SESSION_DIR_S2C);
    EXPECT_TRUE((uint64_t)session_get0_ex_data(sess, tcp_builtin_ex) == (TCP_SYN_RECVED | TCP_SYNACK_RECVED | TCP_C2S_PAYLOAD_RECVED));

    // check session manager info
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_TCP, SESSION_STATE_OPENING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_TCP, SESSION_STATE_CLOSING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_TCP, SESSION_STATE_ACTIVE) == 1);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_UDP, SESSION_STATE_OPENING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_UDP, SESSION_STATE_CLOSING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_UDP, SESSION_STATE_ACTIVE) == 0);

    printf("\n===> Atfer S2C Ack Packet <=== \n\n");
    session_manager_dispatch(mgr, sess);

    /**************************************************************************
     * s2c http resp packet1
     **************************************************************************/

    packet_parse(&pkt, (const char *)tcp_pkt6_s2c_http_resq_1, sizeof(tcp_pkt6_s2c_http_resq_1));
    sess = session_manager_update(mgr, &pkt);
    EXPECT_TRUE(sess);

    // check session info
    EXPECT_TRUE(session_get_id(sess) == 0);
    memset(buffer, 0, sizeof(buffer));
    tuple6_tostring(session_get0_tuple6(sess), buffer, sizeof(buffer));
    EXPECT_STREQ(buffer, "192.168.38.105:60111 -> 93.184.216.34:80, proto: 6, zone: 0");
    EXPECT_TRUE(session_get_tuple6_dir(sess) == SESSION_DIR_C2S);
    EXPECT_TRUE(session_get_state(sess) == SESSION_STATE_ACTIVE);
    EXPECT_TRUE(session_get_type(sess) == SESSION_TYPE_TCP);
    EXPECT_TRUE(session_get_c2s_bytes(sess) == 78 + 66 + 145);
    EXPECT_TRUE(session_get_s2c_bytes(sess) == 74 + 66 + 1354);
    EXPECT_TRUE(session_get_c2s_packets(sess) == 1 + 1 + 1);
    EXPECT_TRUE(session_get_s2c_packets(sess) == 1 + 1 + 1);
    EXPECT_TRUE(session_get_create_time(sess) != 0);
    EXPECT_TRUE(session_get_last_time(sess) != 0);
    EXPECT_TRUE(session_get_create_time(sess) == session_get_last_time(sess));
    EXPECT_TRUE(session_get0_cur_pkt(sess) == &pkt);
    EXPECT_TRUE(session_get_cur_dir(sess) == SESSION_DIR_S2C);
    EXPECT_TRUE((uint64_t)session_get0_ex_data(sess, tcp_builtin_ex) == (TCP_SYN_RECVED | TCP_SYNACK_RECVED | TCP_C2S_PAYLOAD_RECVED | TCP_S2C_PAYLOAD_RECVED));

    // check session manager info
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_TCP, SESSION_STATE_OPENING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_TCP, SESSION_STATE_CLOSING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_TCP, SESSION_STATE_ACTIVE) == 1);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_UDP, SESSION_STATE_OPENING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_UDP, SESSION_STATE_CLOSING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_UDP, SESSION_STATE_ACTIVE) == 0);

    printf("\n===> Atfer S2C HTTP Resp Packet1 <=== \n\n");
    session_manager_dispatch(mgr, sess);

    /**************************************************************************
     * s2c http resp packet2
     **************************************************************************/

    packet_parse(&pkt, (const char *)tcp_pkt7_s2c_http_resp_2, sizeof(tcp_pkt7_s2c_http_resp_2));
    sess = session_manager_update(mgr, &pkt);
    EXPECT_TRUE(sess);

    // check session info
    EXPECT_TRUE(session_get_id(sess) == 0);
    memset(buffer, 0, sizeof(buffer));
    tuple6_tostring(session_get0_tuple6(sess), buffer, sizeof(buffer));
    EXPECT_STREQ(buffer, "192.168.38.105:60111 -> 93.184.216.34:80, proto: 6, zone: 0");
    EXPECT_TRUE(session_get_tuple6_dir(sess) == SESSION_DIR_C2S);
    EXPECT_TRUE(session_get_state(sess) == SESSION_STATE_ACTIVE);
    EXPECT_TRUE(session_get_type(sess) == SESSION_TYPE_TCP);
    EXPECT_TRUE(session_get_c2s_bytes(sess) == 78 + 66 + 145);
    EXPECT_TRUE(session_get_s2c_bytes(sess) == 74 + 66 + 1354 + 385);
    EXPECT_TRUE(session_get_c2s_packets(sess) == 1 + 1 + 1);
    EXPECT_TRUE(session_get_s2c_packets(sess) == 1 + 1 + 1 + 1);
    EXPECT_TRUE(session_get_create_time(sess) != 0);
    EXPECT_TRUE(session_get_last_time(sess) != 0);
    EXPECT_TRUE(session_get_create_time(sess) == session_get_last_time(sess));
    EXPECT_TRUE(session_get0_cur_pkt(sess) == &pkt);
    EXPECT_TRUE(session_get_cur_dir(sess) == SESSION_DIR_S2C);
    EXPECT_TRUE((uint64_t)session_get0_ex_data(sess, tcp_builtin_ex) == (TCP_SYN_RECVED | TCP_SYNACK_RECVED | TCP_C2S_PAYLOAD_RECVED | TCP_S2C_PAYLOAD_RECVED));

    // check session manager info
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_TCP, SESSION_STATE_OPENING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_TCP, SESSION_STATE_CLOSING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_TCP, SESSION_STATE_ACTIVE) == 1);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_UDP, SESSION_STATE_OPENING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_UDP, SESSION_STATE_CLOSING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_UDP, SESSION_STATE_ACTIVE) == 0);

    printf("\n===> Atfer S2C HTTP Resp Packet2 <=== \n\n");
    session_manager_dispatch(mgr, sess);

    /**************************************************************************
     * c2s ack packet
     **************************************************************************/

    packet_parse(&pkt, (const char *)tcp_pkt8_c2s_ack, sizeof(tcp_pkt8_c2s_ack));
    sess = session_manager_update(mgr, &pkt);
    EXPECT_TRUE(sess);

    // check session info
    EXPECT_TRUE(session_get_id(sess) == 0);
    memset(buffer, 0, sizeof(buffer));
    tuple6_tostring(session_get0_tuple6(sess), buffer, sizeof(buffer));
    EXPECT_STREQ(buffer, "192.168.38.105:60111 -> 93.184.216.34:80, proto: 6, zone: 0");
    EXPECT_TRUE(session_get_tuple6_dir(sess) == SESSION_DIR_C2S);
    EXPECT_TRUE(session_get_state(sess) == SESSION_STATE_ACTIVE);
    EXPECT_TRUE(session_get_type(sess) == SESSION_TYPE_TCP);
    EXPECT_TRUE(session_get_c2s_bytes(sess) == 78 + 66 + 145 + 66);
    EXPECT_TRUE(session_get_s2c_bytes(sess) == 74 + 66 + 1354 + 385);
    EXPECT_TRUE(session_get_c2s_packets(sess) == 1 + 1 + 1 + 1);
    EXPECT_TRUE(session_get_s2c_packets(sess) == 1 + 1 + 1 + 1);
    EXPECT_TRUE(session_get_create_time(sess) != 0);
    EXPECT_TRUE(session_get_last_time(sess) != 0);
    EXPECT_TRUE(session_get_create_time(sess) == session_get_last_time(sess));
    EXPECT_TRUE(session_get0_cur_pkt(sess) == &pkt);
    EXPECT_TRUE(session_get_cur_dir(sess) == SESSION_DIR_C2S);
    EXPECT_TRUE((uint64_t)session_get0_ex_data(sess, tcp_builtin_ex) == (TCP_SYN_RECVED | TCP_SYNACK_RECVED | TCP_C2S_PAYLOAD_RECVED | TCP_S2C_PAYLOAD_RECVED));

    // check session manager info
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_TCP, SESSION_STATE_OPENING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_TCP, SESSION_STATE_CLOSING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_TCP, SESSION_STATE_ACTIVE) == 1);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_UDP, SESSION_STATE_OPENING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_UDP, SESSION_STATE_CLOSING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_UDP, SESSION_STATE_ACTIVE) == 0);

    printf("\n===> Atfer C2S Ack Packet2 <=== \n\n");
    session_manager_dispatch(mgr, sess);

    /**************************************************************************
     * c2s fin packet
     **************************************************************************/

    packet_parse(&pkt, (const char *)tcp_pkt9_c2s_fin, sizeof(tcp_pkt9_c2s_fin));
    sess = session_manager_update(mgr, &pkt);
    EXPECT_TRUE(sess);

    // check session info
    EXPECT_TRUE(session_get_id(sess) == 0);
    memset(buffer, 0, sizeof(buffer));
    tuple6_tostring(session_get0_tuple6(sess), buffer, sizeof(buffer));
    EXPECT_STREQ(buffer, "192.168.38.105:60111 -> 93.184.216.34:80, proto: 6, zone: 0");
    EXPECT_TRUE(session_get_tuple6_dir(sess) == SESSION_DIR_C2S);
    EXPECT_TRUE(session_get_state(sess) == SESSION_STATE_ACTIVE);
    EXPECT_TRUE(session_get_type(sess) == SESSION_TYPE_TCP);
    EXPECT_TRUE(session_get_c2s_bytes(sess) == 78 + 66 + 145 + 66 + 66);
    EXPECT_TRUE(session_get_s2c_bytes(sess) == 74 + 66 + 1354 + 385);
    EXPECT_TRUE(session_get_c2s_packets(sess) == 1 + 1 + 1 + 1 + 1);
    EXPECT_TRUE(session_get_s2c_packets(sess) == 1 + 1 + 1 + 1);
    EXPECT_TRUE(session_get_create_time(sess) != 0);
    EXPECT_TRUE(session_get_last_time(sess) != 0);
    EXPECT_TRUE(session_get_create_time(sess) == session_get_last_time(sess));
    EXPECT_TRUE(session_get0_cur_pkt(sess) == &pkt);
    EXPECT_TRUE(session_get_cur_dir(sess) == SESSION_DIR_C2S);
    EXPECT_TRUE((uint64_t)session_get0_ex_data(sess, tcp_builtin_ex) == (TCP_SYN_RECVED | TCP_SYNACK_RECVED | TCP_C2S_PAYLOAD_RECVED | TCP_S2C_PAYLOAD_RECVED | TCP_C2S_FIN_RECVED));

    // check session manager info
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_TCP, SESSION_STATE_OPENING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_TCP, SESSION_STATE_CLOSING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_TCP, SESSION_STATE_ACTIVE) == 1);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_UDP, SESSION_STATE_OPENING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_UDP, SESSION_STATE_CLOSING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_UDP, SESSION_STATE_ACTIVE) == 0);

    printf("\n===> Atfer C2S FIN Packet <=== \n\n");
    session_manager_dispatch(mgr, sess);

    /**************************************************************************
     * s2c fin packet
     **************************************************************************/

    packet_parse(&pkt, (const char *)tcp_pkt10_s2c_fin, sizeof(tcp_pkt10_s2c_fin));
    sess = session_manager_update(mgr, &pkt);
    EXPECT_TRUE(sess);

    // check session info
    EXPECT_TRUE(session_get_id(sess) == 0);
    memset(buffer, 0, sizeof(buffer));
    tuple6_tostring(session_get0_tuple6(sess), buffer, sizeof(buffer));
    EXPECT_STREQ(buffer, "192.168.38.105:60111 -> 93.184.216.34:80, proto: 6, zone: 0");
    EXPECT_TRUE(session_get_tuple6_dir(sess) == SESSION_DIR_C2S);
    EXPECT_TRUE(session_get_state(sess) == SESSION_STATE_CLOSING);
    EXPECT_TRUE(session_get_type(sess) == SESSION_TYPE_TCP);
    EXPECT_TRUE(session_get_c2s_bytes(sess) == 78 + 66 + 145 + 66 + 66);
    EXPECT_TRUE(session_get_s2c_bytes(sess) == 74 + 66 + 1354 + 385 + 66);
    EXPECT_TRUE(session_get_c2s_packets(sess) == 1 + 1 + 1 + 1 + 1);
    EXPECT_TRUE(session_get_s2c_packets(sess) == 1 + 1 + 1 + 1 + 1);
    EXPECT_TRUE(session_get_create_time(sess) != 0);
    EXPECT_TRUE(session_get_last_time(sess) != 0);
    EXPECT_TRUE(session_get_create_time(sess) == session_get_last_time(sess));
    EXPECT_TRUE(session_get0_cur_pkt(sess) == &pkt);
    EXPECT_TRUE(session_get_cur_dir(sess) == SESSION_DIR_S2C);
    EXPECT_TRUE((uint64_t)session_get0_ex_data(sess, tcp_builtin_ex) == (TCP_SYN_RECVED | TCP_SYNACK_RECVED | TCP_C2S_PAYLOAD_RECVED | TCP_S2C_PAYLOAD_RECVED | TCP_C2S_FIN_RECVED | TCP_S2C_FIN_RECVED));

    // check session manager info
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_TCP, SESSION_STATE_OPENING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_TCP, SESSION_STATE_CLOSING) == 1);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_TCP, SESSION_STATE_ACTIVE) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_UDP, SESSION_STATE_OPENING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_UDP, SESSION_STATE_CLOSING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_UDP, SESSION_STATE_ACTIVE) == 0);

    printf("\n===> Atfer C2S FIN Packet <=== \n\n");
    session_manager_dispatch(mgr, sess);

    /**************************************************************************
     * c2s ack packet
     **************************************************************************/

    packet_parse(&pkt, (const char *)tcp_pkt11_c2s_ack, sizeof(tcp_pkt11_c2s_ack));
    sess = session_manager_update(mgr, &pkt);
    EXPECT_TRUE(sess);

    // check session info
    EXPECT_TRUE(session_get_id(sess) == 0);
    memset(buffer, 0, sizeof(buffer));
    tuple6_tostring(session_get0_tuple6(sess), buffer, sizeof(buffer));
    EXPECT_STREQ(buffer, "192.168.38.105:60111 -> 93.184.216.34:80, proto: 6, zone: 0");
    EXPECT_TRUE(session_get_tuple6_dir(sess) == SESSION_DIR_C2S);
    EXPECT_TRUE(session_get_state(sess) == SESSION_STATE_CLOSING);
    EXPECT_TRUE(session_get_type(sess) == SESSION_TYPE_TCP);
    EXPECT_TRUE(session_get_c2s_bytes(sess) == 78 + 66 + 145 + 66 + 66);
    EXPECT_TRUE(session_get_s2c_bytes(sess) == 74 + 66 + 1354 + 385 + 66);
    EXPECT_TRUE(session_get_c2s_packets(sess) == 1 + 1 + 1 + 1 + 1);
    EXPECT_TRUE(session_get_s2c_packets(sess) == 1 + 1 + 1 + 1 + 1);
    EXPECT_TRUE(session_get_create_time(sess) != 0);
    EXPECT_TRUE(session_get_last_time(sess) != 0);
    EXPECT_TRUE(session_get_create_time(sess) == session_get_last_time(sess));
    EXPECT_TRUE(session_get0_cur_pkt(sess) == NULL);
    EXPECT_TRUE(session_get_cur_dir(sess) == SESSION_DIR_NONE);
    EXPECT_TRUE((uint64_t)session_get0_ex_data(sess, tcp_builtin_ex) == (TCP_SYN_RECVED | TCP_SYNACK_RECVED | TCP_C2S_PAYLOAD_RECVED | TCP_S2C_PAYLOAD_RECVED | TCP_C2S_FIN_RECVED | TCP_S2C_FIN_RECVED));

    // check session manager info
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_TCP, SESSION_STATE_OPENING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_TCP, SESSION_STATE_CLOSING) == 1);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_TCP, SESSION_STATE_ACTIVE) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_UDP, SESSION_STATE_OPENING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_UDP, SESSION_STATE_CLOSING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_UDP, SESSION_STATE_ACTIVE) == 0);

    printf("\n===> Atfer C2S ACK Packet <=== \n\n");
    session_manager_dispatch(mgr, sess);

    /**************************************************************************
     * timeout
     **************************************************************************/

    printf("\n===> Atfer timeout <=== \n\n");
    for (int i = 0; i < 4; i++)
    {
        timestamp_update();
        session_manager_dispatch(mgr, session_manager_expire(mgr));
        sleep(1);
    }

    // check sess mgr
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_TCP, SESSION_STATE_OPENING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_TCP, SESSION_STATE_CLOSING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_TCP, SESSION_STATE_ACTIVE) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_UDP, SESSION_STATE_OPENING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_UDP, SESSION_STATE_CLOSING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_UDP, SESSION_STATE_ACTIVE) == 0);

    // destory
    session_manager_destroy(mgr);
}
#endif

#if 1
/*
 * packet: udp c2s packet & udp s2c packet
 *
 * note: the udp c2s packet can trigger a change in session status from INIT to ACTIVE
 *       trigger OPENING and ACTIVE event
 * note: the udp s2c packet keep the session status in ACTIVE
 *       trigger ACTIVE event
 */
TEST(SESSION_MANAGER, UDP_FULL_STREAM)
{
    char buffer[1024];
    uint64_t max_session_num = 16;
    struct packet pkt;
    struct session *sess = NULL;
    struct session_manager *mgr = NULL;

    timestamp_update();
    plugin_init();

    mgr = session_manager_create(max_session_num);
    EXPECT_TRUE(mgr != NULL);
    session_manager_set_session_eventcb(mgr, plugin_dispatch, (void *)plugin_ctx);
    session_manager_set_timeout_toclosing(mgr, 1000);
    session_manager_set_timeout_toclosed(mgr, 2000);

    /**************************************************************************
     * UDP c2s packet
     **************************************************************************/

    packet_parse(&pkt, (const char *)udp_pkt1_dns_req, sizeof(udp_pkt1_dns_req));
    sess = session_manager_update(mgr, &pkt);
    EXPECT_TRUE(sess);

    // check session info
    EXPECT_TRUE(session_get_id(sess) == 0);
    memset(buffer, 0, sizeof(buffer));
    tuple6_tostring(session_get0_tuple6(sess), buffer, sizeof(buffer));
    EXPECT_STREQ(buffer, "192.168.38.105:61099 -> 121.14.154.93:53, proto: 17, zone: 0");
    EXPECT_TRUE(session_get_tuple6_dir(sess) == SESSION_DIR_C2S);
    EXPECT_TRUE(session_get_state(sess) == SESSION_STATE_ACTIVE);
    EXPECT_TRUE(session_get_type(sess) == SESSION_TYPE_UDP);
    EXPECT_TRUE(session_get_c2s_bytes(sess) == 74);
    EXPECT_TRUE(session_get_s2c_bytes(sess) == 0);
    EXPECT_TRUE(session_get_c2s_packets(sess) == 1);
    EXPECT_TRUE(session_get_s2c_packets(sess) == 0);
    EXPECT_TRUE(session_get_create_time(sess) != 0);
    EXPECT_TRUE(session_get_last_time(sess) != 0);
    EXPECT_TRUE(session_get_create_time(sess) == session_get_last_time(sess));
    EXPECT_TRUE(session_get0_cur_pkt(sess) == &pkt);
    EXPECT_TRUE(session_get_cur_dir(sess) == SESSION_DIR_C2S);
    EXPECT_TRUE((uint64_t)session_get0_ex_data(sess, udp_builtin_ex) == UDP_C2S_RECVED);

    // check session manager info
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_TCP, SESSION_STATE_OPENING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_TCP, SESSION_STATE_CLOSING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_TCP, SESSION_STATE_ACTIVE) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_UDP, SESSION_STATE_OPENING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_UDP, SESSION_STATE_CLOSING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_UDP, SESSION_STATE_ACTIVE) == 1);

    printf("\n===> Atfer UDP c2s Packet <=== \n\n");
    session_manager_dispatch(mgr, sess);

    /**************************************************************************
     * UDP s2c packet
     **************************************************************************/

    packet_parse(&pkt, (const char *)udp_pkt2_dns_resp, sizeof(udp_pkt2_dns_resp));
    sess = session_manager_update(mgr, &pkt);
    EXPECT_TRUE(sess);

    // check session info
    EXPECT_TRUE(session_get_id(sess) == 0);
    memset(buffer, 0, sizeof(buffer));
    tuple6_tostring(session_get0_tuple6(sess), buffer, sizeof(buffer));
    EXPECT_STREQ(buffer, "192.168.38.105:61099 -> 121.14.154.93:53, proto: 17, zone: 0");
    EXPECT_TRUE(session_get_tuple6_dir(sess) == SESSION_DIR_C2S);
    EXPECT_TRUE(session_get_state(sess) == SESSION_STATE_ACTIVE);
    EXPECT_TRUE(session_get_type(sess) == SESSION_TYPE_UDP);
    EXPECT_TRUE(session_get_c2s_bytes(sess) == 74);
    EXPECT_TRUE(session_get_s2c_bytes(sess) == 550);
    EXPECT_TRUE(session_get_c2s_packets(sess) == 1);
    EXPECT_TRUE(session_get_s2c_packets(sess) == 1);
    EXPECT_TRUE(session_get_create_time(sess) != 0);
    EXPECT_TRUE(session_get_last_time(sess) != 0);
    EXPECT_TRUE(session_get_create_time(sess) == session_get_last_time(sess));
    EXPECT_TRUE(session_get0_cur_pkt(sess) == &pkt);
    EXPECT_TRUE(session_get_cur_dir(sess) == SESSION_DIR_S2C);
    EXPECT_TRUE((uint64_t)session_get0_ex_data(sess, udp_builtin_ex) == (UDP_C2S_RECVED | UDP_S2C_RECVED));

    // check session manager info
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_TCP, SESSION_STATE_OPENING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_TCP, SESSION_STATE_CLOSING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_TCP, SESSION_STATE_ACTIVE) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_UDP, SESSION_STATE_OPENING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_UDP, SESSION_STATE_CLOSING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_UDP, SESSION_STATE_ACTIVE) == 1);

    printf("\n===> Atfer UDP c2s Packet <=== \n\n");
    session_manager_dispatch(mgr, sess);

    /**************************************************************************
     * timeout
     **************************************************************************/

    for (int i = 0; i < 4; i++)
    {
        timestamp_update();
        session_manager_dispatch(mgr, session_manager_expire(mgr));
        sleep(1);
    }

    // check sess mgr
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_TCP, SESSION_STATE_OPENING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_TCP, SESSION_STATE_CLOSING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_TCP, SESSION_STATE_ACTIVE) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_UDP, SESSION_STATE_OPENING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_UDP, SESSION_STATE_CLOSING) == 0);
    EXPECT_TRUE(session_manager_get_sessions(mgr, SESSION_TYPE_UDP, SESSION_STATE_ACTIVE) == 0);

    // destory
    session_manager_destroy(mgr);
}
#endif

// opening -> closing : self protect
// opening -> closed

int main(int argc, char **argv)
{
    ::testing::InitGoogleTest(&argc, argv);
    return RUN_ALL_TESTS();
}
