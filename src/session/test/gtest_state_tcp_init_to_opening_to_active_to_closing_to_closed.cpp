// TCP state machine test: init -> opening -> active -> closing -> closed

#include "test_utils.h"

#if 1
TEST(TCP_INIT_TO_OPENING_TO_ACTIVE_TO_CLOSING_TO_CLOSED, TEST)
{
    char buffer[1024];
    struct packet pkt;
    struct session *sess = NULL;
    struct session_manager *mgr = NULL;

    timestamp_update();

    mgr = session_manager_create(&config);
    EXPECT_TRUE(mgr != NULL);

    // C2S SYN Packet
    printf("=> packet parse: TCP C2S SYN packet\n");
    packet_parse(&pkt, (const char *)tcp_pkt1_c2s_syn, sizeof(tcp_pkt1_c2s_syn));
    printf("<= packet parse\n\n");
    sess = session_manager_update_session(mgr, &pkt);
    EXPECT_TRUE(sess);

    EXPECT_TRUE(session_get_id(sess) == 0);
    memset(buffer, 0, sizeof(buffer));
    tuple6_tostring(session_get0_key(sess), buffer, sizeof(buffer));
    EXPECT_STREQ(buffer, "192.168.38.105:60111 -> 93.184.216.34:80, proto: 6, domain: 0");
    EXPECT_TRUE(session_get_key_dir(sess) == SESSION_DIR_C2S);
    EXPECT_TRUE(session_get_state(sess) == SESSION_STATE_OPENING);
    EXPECT_TRUE(session_get_type(sess) == SESSION_TYPE_TCP);
    EXPECT_TRUE(session_get_dup_traffic_flag(sess) == DUP_TRAFFIC_NO);
    EXPECT_TRUE(session_get_closing_reasion(sess) == 0);
    EXPECT_TRUE(session_get_c2s_bytes(sess) == 78);
    EXPECT_TRUE(session_get_s2c_bytes(sess) == 0);
    EXPECT_TRUE(session_get_c2s_packets(sess) == 1);
    EXPECT_TRUE(session_get_s2c_packets(sess) == 0);
    EXPECT_TRUE(session_get_create_time(sess) == timestamp_get_sec());
    EXPECT_TRUE(session_get_last_time(sess) == timestamp_get_sec());
    EXPECT_TRUE(session_get0_cur_pkt(sess) == &pkt);
    EXPECT_TRUE(session_get_cur_dir(sess) == SESSION_DIR_C2S);
    EXPECT_TRUE(session_get_tcp_state(sess) == TCP_SYN_RECVED);
    EXPECT_TRUE(session_get0_c2s_1st_pkt(sess) != NULL);
    EXPECT_TRUE(session_get0_s2c_1st_pkt(sess) == NULL);
    EXPECT_TRUE(session_get0_1st_pkt(sess) == session_get0_c2s_1st_pkt(sess));

    __session_dispatch(sess);

    __session_manager_check_counter(mgr, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0);

    sleep(1);
    timestamp_update();

    // S2C SYNACK Packet
    printf("=> packet parse: TCP S2C SYNACK packet\n");
    packet_parse(&pkt, (const char *)tcp_pkt2_s2c_syn_ack, sizeof(tcp_pkt2_s2c_syn_ack));
    printf("<= packet parse\n\n");
    sess = session_manager_update_session(mgr, &pkt);
    EXPECT_TRUE(sess);

    EXPECT_TRUE(session_get_id(sess) == 0);
    memset(buffer, 0, sizeof(buffer));
    tuple6_tostring(session_get0_key(sess), buffer, sizeof(buffer));
    EXPECT_STREQ(buffer, "192.168.38.105:60111 -> 93.184.216.34:80, proto: 6, domain: 0");
    EXPECT_TRUE(session_get_key_dir(sess) == SESSION_DIR_C2S);
    EXPECT_TRUE(session_get_state(sess) == SESSION_STATE_OPENING);
    EXPECT_TRUE(session_get_type(sess) == SESSION_TYPE_TCP);
    EXPECT_TRUE(session_get_dup_traffic_flag(sess) == DUP_TRAFFIC_NO);
    EXPECT_TRUE(session_get_closing_reasion(sess) == 0);
    EXPECT_TRUE(session_get_c2s_bytes(sess) == 78);
    EXPECT_TRUE(session_get_s2c_bytes(sess) == 74);
    EXPECT_TRUE(session_get_c2s_packets(sess) == 1);
    EXPECT_TRUE(session_get_s2c_packets(sess) == 1);
    EXPECT_TRUE(session_get_create_time(sess) < timestamp_get_sec());
    EXPECT_TRUE(session_get_last_time(sess) == timestamp_get_sec());
    EXPECT_TRUE(session_get0_cur_pkt(sess) == &pkt);
    EXPECT_TRUE(session_get_cur_dir(sess) == SESSION_DIR_S2C);
    EXPECT_TRUE(session_get_tcp_state(sess) == (TCP_SYN_RECVED | TCP_SYNACK_RECVED));
    EXPECT_TRUE(session_get0_c2s_1st_pkt(sess) != NULL);
    EXPECT_TRUE(session_get0_s2c_1st_pkt(sess) != NULL);

    __session_dispatch(sess);

    __session_manager_check_counter(mgr, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0);

    sleep(1);
    timestamp_update();

    // C2S ACK Packet
    printf("=> packet parse: TCP C2S ACK packet\n");
    packet_parse(&pkt, (const char *)tcp_pkt3_c2s_ack, sizeof(tcp_pkt3_c2s_ack));
    printf("<= packet parse\n\n");
    sess = session_manager_update_session(mgr, &pkt);
    EXPECT_TRUE(sess);

    EXPECT_TRUE(session_get_id(sess) == 0);
    memset(buffer, 0, sizeof(buffer));
    tuple6_tostring(session_get0_key(sess), buffer, sizeof(buffer));
    EXPECT_STREQ(buffer, "192.168.38.105:60111 -> 93.184.216.34:80, proto: 6, domain: 0");
    EXPECT_TRUE(session_get_key_dir(sess) == SESSION_DIR_C2S);
    EXPECT_TRUE(session_get_state(sess) == SESSION_STATE_OPENING);
    EXPECT_TRUE(session_get_type(sess) == SESSION_TYPE_TCP);
    EXPECT_TRUE(session_get_dup_traffic_flag(sess) == DUP_TRAFFIC_NO);
    EXPECT_TRUE(session_get_closing_reasion(sess) == 0);
    EXPECT_TRUE(session_get_c2s_bytes(sess) == 78 + 66);
    EXPECT_TRUE(session_get_s2c_bytes(sess) == 74);
    EXPECT_TRUE(session_get_c2s_packets(sess) == 1 + 1);
    EXPECT_TRUE(session_get_s2c_packets(sess) == 1);
    EXPECT_TRUE(session_get_create_time(sess) < timestamp_get_sec());
    EXPECT_TRUE(session_get_last_time(sess) == timestamp_get_sec());
    EXPECT_TRUE(session_get0_cur_pkt(sess) == &pkt);
    EXPECT_TRUE(session_get_cur_dir(sess) == SESSION_DIR_C2S);
    EXPECT_TRUE(session_get_tcp_state(sess) == (TCP_SYN_RECVED | TCP_SYNACK_RECVED | TCP_C2S_ACK_RECVED));
    EXPECT_TRUE(session_get0_c2s_1st_pkt(sess) != NULL);
    EXPECT_TRUE(session_get0_s2c_1st_pkt(sess) != NULL);

    __session_dispatch(sess);

    __session_manager_check_counter(mgr, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0);

    sleep(1);
    timestamp_update();

    // C2S REQ Packet
    printf("=> packet parse: TCP C2S REQ packet\n");
    packet_parse(&pkt, (const char *)tcp_pkt4_c2s_http_req, sizeof(tcp_pkt4_c2s_http_req));
    printf("<= packet parse\n\n");
    sess = session_manager_update_session(mgr, &pkt);
    EXPECT_TRUE(sess);

    EXPECT_TRUE(session_get_id(sess) == 0);
    memset(buffer, 0, sizeof(buffer));
    tuple6_tostring(session_get0_key(sess), buffer, sizeof(buffer));
    EXPECT_STREQ(buffer, "192.168.38.105:60111 -> 93.184.216.34:80, proto: 6, domain: 0");
    EXPECT_TRUE(session_get_key_dir(sess) == SESSION_DIR_C2S);
    EXPECT_TRUE(session_get_state(sess) == SESSION_STATE_ACTIVE);
    EXPECT_TRUE(session_get_type(sess) == SESSION_TYPE_TCP);
    EXPECT_TRUE(session_get_dup_traffic_flag(sess) == DUP_TRAFFIC_NO);
    EXPECT_TRUE(session_get_closing_reasion(sess) == 0);
    EXPECT_TRUE(session_get_c2s_bytes(sess) == 78 + 66 + 145);
    EXPECT_TRUE(session_get_s2c_bytes(sess) == 74);
    EXPECT_TRUE(session_get_c2s_packets(sess) == 1 + 1 + 1);
    EXPECT_TRUE(session_get_s2c_packets(sess) == 1);
    EXPECT_TRUE(session_get_create_time(sess) < timestamp_get_sec());
    EXPECT_TRUE(session_get_last_time(sess) == timestamp_get_sec());
    EXPECT_TRUE(session_get0_cur_pkt(sess) == &pkt);
    EXPECT_TRUE(session_get_cur_dir(sess) == SESSION_DIR_C2S);
    EXPECT_TRUE(session_get_tcp_state(sess) == (TCP_SYN_RECVED | TCP_SYNACK_RECVED | TCP_C2S_ACK_RECVED | TCP_C2S_DATA_RECVED));
    EXPECT_TRUE(session_get0_c2s_1st_pkt(sess) != NULL);
    EXPECT_TRUE(session_get0_s2c_1st_pkt(sess) != NULL);

    __session_dispatch(sess);

    __session_manager_check_counter(mgr, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0);

    sleep(1);
    timestamp_update();

    // S2C ACK Packet
    printf("=> packet parse: TCP S2C ACK packet\n");
    packet_parse(&pkt, (const char *)tcp_pkt5_s2c_ack, sizeof(tcp_pkt5_s2c_ack));
    printf("<= packet parse\n\n");
    sess = session_manager_update_session(mgr, &pkt);
    EXPECT_TRUE(sess);

    EXPECT_TRUE(session_get_id(sess) == 0);
    memset(buffer, 0, sizeof(buffer));
    tuple6_tostring(session_get0_key(sess), buffer, sizeof(buffer));
    EXPECT_STREQ(buffer, "192.168.38.105:60111 -> 93.184.216.34:80, proto: 6, domain: 0");
    EXPECT_TRUE(session_get_key_dir(sess) == SESSION_DIR_C2S);
    EXPECT_TRUE(session_get_state(sess) == SESSION_STATE_ACTIVE);
    EXPECT_TRUE(session_get_type(sess) == SESSION_TYPE_TCP);
    EXPECT_TRUE(session_get_dup_traffic_flag(sess) == DUP_TRAFFIC_NO);
    EXPECT_TRUE(session_get_closing_reasion(sess) == 0);
    EXPECT_TRUE(session_get_c2s_bytes(sess) == 78 + 66 + 145);
    EXPECT_TRUE(session_get_s2c_bytes(sess) == 74 + 66);
    EXPECT_TRUE(session_get_c2s_packets(sess) == 1 + 1 + 1);
    EXPECT_TRUE(session_get_s2c_packets(sess) == 1 + 1);
    EXPECT_TRUE(session_get_create_time(sess) < timestamp_get_sec());
    EXPECT_TRUE(session_get_last_time(sess) == timestamp_get_sec());
    EXPECT_TRUE(session_get0_cur_pkt(sess) == &pkt);
    EXPECT_TRUE(session_get_cur_dir(sess) == SESSION_DIR_S2C);
    EXPECT_TRUE(session_get_tcp_state(sess) == (TCP_SYN_RECVED | TCP_SYNACK_RECVED | TCP_C2S_ACK_RECVED | TCP_S2C_ACK_RECVED | TCP_C2S_DATA_RECVED));
    EXPECT_TRUE(session_get0_c2s_1st_pkt(sess) != NULL);
    EXPECT_TRUE(session_get0_s2c_1st_pkt(sess) != NULL);

    __session_dispatch(sess);

    __session_manager_check_counter(mgr, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0);

    sleep(1);
    timestamp_update();

    // S2C HTTP Resp Packet1
    printf("=> packet parse: TCP S2C Resp packet1\n");
    packet_parse(&pkt, (const char *)tcp_pkt6_s2c_http_resq_1, sizeof(tcp_pkt6_s2c_http_resq_1));
    printf("<= packet parse\n\n");
    sess = session_manager_update_session(mgr, &pkt);
    EXPECT_TRUE(sess);

    EXPECT_TRUE(session_get_id(sess) == 0);
    memset(buffer, 0, sizeof(buffer));
    tuple6_tostring(session_get0_key(sess), buffer, sizeof(buffer));
    EXPECT_STREQ(buffer, "192.168.38.105:60111 -> 93.184.216.34:80, proto: 6, domain: 0");
    EXPECT_TRUE(session_get_key_dir(sess) == SESSION_DIR_C2S);
    EXPECT_TRUE(session_get_state(sess) == SESSION_STATE_ACTIVE);
    EXPECT_TRUE(session_get_type(sess) == SESSION_TYPE_TCP);
    EXPECT_TRUE(session_get_dup_traffic_flag(sess) == DUP_TRAFFIC_NO);
    EXPECT_TRUE(session_get_closing_reasion(sess) == 0);
    EXPECT_TRUE(session_get_c2s_bytes(sess) == 78 + 66 + 145);
    EXPECT_TRUE(session_get_s2c_bytes(sess) == 74 + 66 + 1354);
    EXPECT_TRUE(session_get_c2s_packets(sess) == 1 + 1 + 1);
    EXPECT_TRUE(session_get_s2c_packets(sess) == 1 + 1 + 1);
    EXPECT_TRUE(session_get_create_time(sess) < timestamp_get_sec());
    EXPECT_TRUE(session_get_last_time(sess) == timestamp_get_sec());
    EXPECT_TRUE(session_get0_cur_pkt(sess) == &pkt);
    EXPECT_TRUE(session_get_cur_dir(sess) == SESSION_DIR_S2C);
    EXPECT_TRUE(session_get_tcp_state(sess) == (TCP_SYN_RECVED | TCP_SYNACK_RECVED | TCP_C2S_ACK_RECVED | TCP_S2C_ACK_RECVED | TCP_C2S_DATA_RECVED | TCP_S2C_DATA_RECVED));
    EXPECT_TRUE(session_get0_c2s_1st_pkt(sess) != NULL);
    EXPECT_TRUE(session_get0_s2c_1st_pkt(sess) != NULL);

    __session_dispatch(sess);

    __session_manager_check_counter(mgr, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0);

    sleep(1);
    timestamp_update();

    // S2C HTTP Resp Packet2
    printf("=> packet parse: TCP S2C Resp packet2\n");
    packet_parse(&pkt, (const char *)tcp_pkt7_s2c_http_resp_2, sizeof(tcp_pkt7_s2c_http_resp_2));
    printf("<= packet parse\n\n");
    sess = session_manager_update_session(mgr, &pkt);
    EXPECT_TRUE(sess);

    EXPECT_TRUE(session_get_id(sess) == 0);
    memset(buffer, 0, sizeof(buffer));
    tuple6_tostring(session_get0_key(sess), buffer, sizeof(buffer));
    EXPECT_STREQ(buffer, "192.168.38.105:60111 -> 93.184.216.34:80, proto: 6, domain: 0");
    EXPECT_TRUE(session_get_key_dir(sess) == SESSION_DIR_C2S);
    EXPECT_TRUE(session_get_state(sess) == SESSION_STATE_ACTIVE);
    EXPECT_TRUE(session_get_type(sess) == SESSION_TYPE_TCP);
    EXPECT_TRUE(session_get_dup_traffic_flag(sess) == DUP_TRAFFIC_NO);
    EXPECT_TRUE(session_get_closing_reasion(sess) == 0);
    EXPECT_TRUE(session_get_c2s_bytes(sess) == 78 + 66 + 145);
    EXPECT_TRUE(session_get_s2c_bytes(sess) == 74 + 66 + 1354 + 385);
    EXPECT_TRUE(session_get_c2s_packets(sess) == 1 + 1 + 1);
    EXPECT_TRUE(session_get_s2c_packets(sess) == 1 + 1 + 1 + 1);
    EXPECT_TRUE(session_get_create_time(sess) < timestamp_get_sec());
    EXPECT_TRUE(session_get_last_time(sess) == timestamp_get_sec());
    EXPECT_TRUE(session_get0_cur_pkt(sess) == &pkt);
    EXPECT_TRUE(session_get_cur_dir(sess) == SESSION_DIR_S2C);
    EXPECT_TRUE(session_get_tcp_state(sess) == (TCP_SYN_RECVED | TCP_SYNACK_RECVED | TCP_C2S_ACK_RECVED | TCP_S2C_ACK_RECVED | TCP_C2S_DATA_RECVED | TCP_S2C_DATA_RECVED));
    EXPECT_TRUE(session_get0_c2s_1st_pkt(sess) != NULL);
    EXPECT_TRUE(session_get0_s2c_1st_pkt(sess) != NULL);

    __session_dispatch(sess);

    __session_manager_check_counter(mgr, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0);

    sleep(1);
    timestamp_update();

    // C2S ACK Packet
    printf("=> packet parse: TCP C2S ACK packet\n");
    packet_parse(&pkt, (const char *)tcp_pkt8_c2s_ack, sizeof(tcp_pkt8_c2s_ack));
    printf("<= packet parse\n\n");
    sess = session_manager_update_session(mgr, &pkt);
    EXPECT_TRUE(sess);

    EXPECT_TRUE(session_get_id(sess) == 0);
    memset(buffer, 0, sizeof(buffer));
    tuple6_tostring(session_get0_key(sess), buffer, sizeof(buffer));
    EXPECT_STREQ(buffer, "192.168.38.105:60111 -> 93.184.216.34:80, proto: 6, domain: 0");
    EXPECT_TRUE(session_get_key_dir(sess) == SESSION_DIR_C2S);
    EXPECT_TRUE(session_get_state(sess) == SESSION_STATE_ACTIVE);
    EXPECT_TRUE(session_get_type(sess) == SESSION_TYPE_TCP);
    EXPECT_TRUE(session_get_dup_traffic_flag(sess) == DUP_TRAFFIC_NO);
    EXPECT_TRUE(session_get_closing_reasion(sess) == 0);
    EXPECT_TRUE(session_get_c2s_bytes(sess) == 78 + 66 + 145 + 66);
    EXPECT_TRUE(session_get_s2c_bytes(sess) == 74 + 66 + 1354 + 385);
    EXPECT_TRUE(session_get_c2s_packets(sess) == 1 + 1 + 1 + 1);
    EXPECT_TRUE(session_get_s2c_packets(sess) == 1 + 1 + 1 + 1);
    EXPECT_TRUE(session_get_create_time(sess) < timestamp_get_sec());
    EXPECT_TRUE(session_get_last_time(sess) == timestamp_get_sec());
    EXPECT_TRUE(session_get0_cur_pkt(sess) == &pkt);
    EXPECT_TRUE(session_get_cur_dir(sess) == SESSION_DIR_C2S);
    EXPECT_TRUE(session_get_tcp_state(sess) == (TCP_SYN_RECVED | TCP_SYNACK_RECVED | TCP_C2S_ACK_RECVED | TCP_S2C_ACK_RECVED | TCP_C2S_DATA_RECVED | TCP_S2C_DATA_RECVED));
    EXPECT_TRUE(session_get0_c2s_1st_pkt(sess) != NULL);
    EXPECT_TRUE(session_get0_s2c_1st_pkt(sess) != NULL);

    __session_dispatch(sess);

    __session_manager_check_counter(mgr, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0);

    sleep(1);
    timestamp_update();

    // C2S FIN Packet
    printf("=> packet parse: TCP C2S FIN packet\n");
    packet_parse(&pkt, (const char *)tcp_pkt9_c2s_fin, sizeof(tcp_pkt9_c2s_fin));
    printf("<= packet parse\n\n");
    sess = session_manager_update_session(mgr, &pkt);
    EXPECT_TRUE(sess);

    EXPECT_TRUE(session_get_id(sess) == 0);
    memset(buffer, 0, sizeof(buffer));
    tuple6_tostring(session_get0_key(sess), buffer, sizeof(buffer));
    EXPECT_STREQ(buffer, "192.168.38.105:60111 -> 93.184.216.34:80, proto: 6, domain: 0");
    EXPECT_TRUE(session_get_key_dir(sess) == SESSION_DIR_C2S);
    EXPECT_TRUE(session_get_state(sess) == SESSION_STATE_ACTIVE);
    EXPECT_TRUE(session_get_type(sess) == SESSION_TYPE_TCP);
    EXPECT_TRUE(session_get_dup_traffic_flag(sess) == DUP_TRAFFIC_NO);
    EXPECT_TRUE(session_get_closing_reasion(sess) == CLOSING_BY_CLIENT_FIN);
    EXPECT_TRUE(session_get_c2s_bytes(sess) == 78 + 66 + 145 + 66 + 66);
    EXPECT_TRUE(session_get_s2c_bytes(sess) == 74 + 66 + 1354 + 385);
    EXPECT_TRUE(session_get_c2s_packets(sess) == 1 + 1 + 1 + 1 + 1);
    EXPECT_TRUE(session_get_s2c_packets(sess) == 1 + 1 + 1 + 1);
    EXPECT_TRUE(session_get_create_time(sess) < timestamp_get_sec());
    EXPECT_TRUE(session_get_last_time(sess) == timestamp_get_sec());
    EXPECT_TRUE(session_get0_cur_pkt(sess) == &pkt);
    EXPECT_TRUE(session_get_cur_dir(sess) == SESSION_DIR_C2S);
    EXPECT_TRUE(session_get_tcp_state(sess) == (TCP_SYN_RECVED | TCP_SYNACK_RECVED | TCP_C2S_ACK_RECVED | TCP_S2C_ACK_RECVED | TCP_C2S_DATA_RECVED | TCP_S2C_DATA_RECVED | TCP_C2S_FIN_RECVED));
    EXPECT_TRUE(session_get0_c2s_1st_pkt(sess) != NULL);
    EXPECT_TRUE(session_get0_s2c_1st_pkt(sess) != NULL);

    __session_dispatch(sess);

    __session_manager_check_counter(mgr, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0);

    sleep(1);
    timestamp_update();

    // S2C FIN Packet
    printf("=> packet parse: TCP S2C FIN packet\n");
    packet_parse(&pkt, (const char *)tcp_pkt10_s2c_fin, sizeof(tcp_pkt10_s2c_fin));
    printf("<= packet parse\n\n");
    sess = session_manager_update_session(mgr, &pkt);
    EXPECT_TRUE(sess);

    EXPECT_TRUE(session_get_id(sess) == 0);
    memset(buffer, 0, sizeof(buffer));
    tuple6_tostring(session_get0_key(sess), buffer, sizeof(buffer));
    EXPECT_STREQ(buffer, "192.168.38.105:60111 -> 93.184.216.34:80, proto: 6, domain: 0");
    EXPECT_TRUE(session_get_key_dir(sess) == SESSION_DIR_C2S);
    EXPECT_TRUE(session_get_state(sess) == SESSION_STATE_CLOSING);
    EXPECT_TRUE(session_get_type(sess) == SESSION_TYPE_TCP);
    EXPECT_TRUE(session_get_dup_traffic_flag(sess) == DUP_TRAFFIC_NO);
    EXPECT_TRUE(session_get_closing_reasion(sess) == CLOSING_BY_CLIENT_FIN);
    EXPECT_TRUE(session_get_c2s_bytes(sess) == 78 + 66 + 145 + 66 + 66);
    EXPECT_TRUE(session_get_s2c_bytes(sess) == 74 + 66 + 1354 + 385 + 66);
    EXPECT_TRUE(session_get_c2s_packets(sess) == 1 + 1 + 1 + 1 + 1);
    EXPECT_TRUE(session_get_s2c_packets(sess) == 1 + 1 + 1 + 1 + 1);
    EXPECT_TRUE(session_get_create_time(sess) < timestamp_get_sec());
    EXPECT_TRUE(session_get_last_time(sess) == timestamp_get_sec());
    EXPECT_TRUE(session_get0_cur_pkt(sess) == &pkt);
    EXPECT_TRUE(session_get_cur_dir(sess) == SESSION_DIR_S2C);
    EXPECT_TRUE(session_get_tcp_state(sess) == (TCP_SYN_RECVED | TCP_SYNACK_RECVED | TCP_C2S_ACK_RECVED | TCP_S2C_ACK_RECVED | TCP_C2S_DATA_RECVED | TCP_S2C_DATA_RECVED | TCP_C2S_FIN_RECVED | TCP_S2C_FIN_RECVED));
    EXPECT_TRUE(session_get0_c2s_1st_pkt(sess) != NULL);
    EXPECT_TRUE(session_get0_s2c_1st_pkt(sess) != NULL);

    __session_dispatch(sess);

    __session_manager_check_counter(mgr, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0);

    sleep(1);
    timestamp_update();

    // C2S ACK Packet
    printf("=> packet parse: TCP C2S ACK packet\n");
    packet_parse(&pkt, (const char *)tcp_pkt11_c2s_ack, sizeof(tcp_pkt11_c2s_ack));
    printf("<= packet parse\n\n");
    sess = session_manager_update_session(mgr, &pkt);
    EXPECT_TRUE(sess);

    EXPECT_TRUE(session_get_id(sess) == 0);
    memset(buffer, 0, sizeof(buffer));
    tuple6_tostring(session_get0_key(sess), buffer, sizeof(buffer));
    EXPECT_STREQ(buffer, "192.168.38.105:60111 -> 93.184.216.34:80, proto: 6, domain: 0");
    EXPECT_TRUE(session_get_key_dir(sess) == SESSION_DIR_C2S);
    EXPECT_TRUE(session_get_state(sess) == SESSION_STATE_CLOSING);
    EXPECT_TRUE(session_get_type(sess) == SESSION_TYPE_TCP);
    EXPECT_TRUE(session_get_dup_traffic_flag(sess) == DUP_TRAFFIC_NO);
    EXPECT_TRUE(session_get_closing_reasion(sess) == CLOSING_BY_CLIENT_FIN);
    EXPECT_TRUE(session_get_c2s_bytes(sess) == 78 + 66 + 145 + 66 + 66 + 66);
    EXPECT_TRUE(session_get_s2c_bytes(sess) == 74 + 66 + 1354 + 385 + 66);
    EXPECT_TRUE(session_get_c2s_packets(sess) == 1 + 1 + 1 + 1 + 1 + 1);
    EXPECT_TRUE(session_get_s2c_packets(sess) == 1 + 1 + 1 + 1 + 1);
    EXPECT_TRUE(session_get_create_time(sess) < timestamp_get_sec());
    EXPECT_TRUE(session_get_last_time(sess) == timestamp_get_sec());
    EXPECT_TRUE(session_get0_cur_pkt(sess) == &pkt);
    EXPECT_TRUE(session_get_cur_dir(sess) == SESSION_DIR_C2S);
    EXPECT_TRUE(session_get_tcp_state(sess) == (TCP_SYN_RECVED | TCP_SYNACK_RECVED | TCP_C2S_ACK_RECVED | TCP_S2C_ACK_RECVED | TCP_C2S_DATA_RECVED | TCP_S2C_DATA_RECVED | TCP_C2S_FIN_RECVED | TCP_S2C_FIN_RECVED));
    EXPECT_TRUE(session_get0_c2s_1st_pkt(sess) != NULL);
    EXPECT_TRUE(session_get0_s2c_1st_pkt(sess) != NULL);

    __session_dispatch(sess);

    __session_manager_check_counter(mgr, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0);
    __session_manager_wait(mgr, CLOSING_BY_CLIENT_FIN);
    __session_manager_check_counter(mgr, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);

    session_manager_destroy(mgr);
}
#endif

int main(int argc, char **argv)
{
    ::testing::InitGoogleTest(&argc, argv);
    return RUN_ALL_TESTS();
}
