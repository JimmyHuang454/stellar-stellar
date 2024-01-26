#include "test_utils.h"

#if 1
TEST(TCP_DUPKT_FILTER_ENABLE, SYN_DUP)
{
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
    EXPECT_TRUE(session_get_dup_traffic_flag(sess) == DUP_TRAFFIC_NO);
    __session_dispatch(sess);

    // C2S SYN dup Packet
    printf("=> packet parse: TCP C2S SYN dup packet\n");
    packet_parse(&pkt, (const char *)tcp_pkt1_c2s_syn, sizeof(tcp_pkt1_c2s_syn));
    printf("<= packet parse\n\n");
    sess = session_manager_update_session(mgr, &pkt);
    EXPECT_TRUE(sess == NULL);
    __session_dispatch(sess);

    // C2S SYN retransmission Packet
    printf("=> packet parse: TCP C2S SYN retransmission packet\n");
    char tcp_pkt_c2s_syn_retransmission[1500] = {0};
    memcpy(tcp_pkt_c2s_syn_retransmission, tcp_pkt1_c2s_syn, sizeof(tcp_pkt1_c2s_syn));
    packet_parse(&pkt, (const char *)tcp_pkt_c2s_syn_retransmission, sizeof(tcp_pkt1_c2s_syn));
    const struct layer_record *ipv4_layer = packet_get_innermost_layer(&pkt, LAYER_TYPE_IPV4);
    EXPECT_TRUE(ipv4_layer);
    const struct ip *hdr = (const struct ip *)ipv4_layer->hdr_ptr;
    ipv4_hdr_set_ipid((struct ip *)hdr, 0x1234);
    printf("<= packet parse\n\n");
    sess = session_manager_update_session(mgr, &pkt);
    EXPECT_TRUE(sess);
    EXPECT_TRUE(session_get_dup_traffic_flag(sess) == DUP_TRAFFIC_YES);
    __session_dispatch(sess);

    __session_manager_check_counter(mgr, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    __session_manager_wait(mgr, CLOSING_BY_TIMEOUT);
    __session_manager_check_counter(mgr, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);

    session_manager_destroy(mgr);
}
#endif

#if 1
TEST(TCP_DUPKT_FILTER_ENABLE, S2C_DUP)
{
    struct packet pkt;
    struct session *sess = NULL;
    struct session_manager *mgr = NULL;

    timestamp_update();

    mgr = session_manager_create(&config);
    EXPECT_TRUE(mgr != NULL);

    // S2C SYNACK Packet
    printf("=> packet parse: TCP S2C SYNACK packet\n");
    packet_parse(&pkt, (const char *)tcp_pkt2_s2c_syn_ack, sizeof(tcp_pkt2_s2c_syn_ack));
    printf("<= packet parse\n\n");
    sess = session_manager_update_session(mgr, &pkt);
    EXPECT_TRUE(sess);
    EXPECT_TRUE(session_get_dup_traffic_flag(sess) == DUP_TRAFFIC_NO);
    __session_dispatch(sess);

    // S2C SYNACK dup Packet
    printf("=> packet parse: TCP S2C SYNACK dup packet\n");
    packet_parse(&pkt, (const char *)tcp_pkt2_s2c_syn_ack, sizeof(tcp_pkt2_s2c_syn_ack));
    printf("<= packet parse\n\n");
    sess = session_manager_update_session(mgr, &pkt);
    EXPECT_TRUE(sess == NULL);
    __session_dispatch(sess);

    // S2C SYNACK retransmission Packet
    printf("=> packet parse: TCP S2C SYNACK retransmission packet\n");
    char tcp_pkt_s2c_synack_retransmission[1500] = {0};
    memcpy(tcp_pkt_s2c_synack_retransmission, tcp_pkt2_s2c_syn_ack, sizeof(tcp_pkt2_s2c_syn_ack));
    packet_parse(&pkt, (const char *)tcp_pkt_s2c_synack_retransmission, sizeof(tcp_pkt2_s2c_syn_ack));
    const struct layer_record *ipv4_layer = packet_get_innermost_layer(&pkt, LAYER_TYPE_IPV4);
    EXPECT_TRUE(ipv4_layer);
    const struct ip *hdr = (const struct ip *)ipv4_layer->hdr_ptr;
    ipv4_hdr_set_ipid((struct ip *)hdr, 0x1234);
    printf("<= packet parse\n\n");
    sess = session_manager_update_session(mgr, &pkt);
    EXPECT_TRUE(sess);
    EXPECT_TRUE(session_get_dup_traffic_flag(sess) == DUP_TRAFFIC_YES);
    __session_dispatch(sess);

    __session_manager_check_counter(mgr, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    __session_manager_wait(mgr, CLOSING_BY_TIMEOUT);
    __session_manager_check_counter(mgr, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);

    session_manager_destroy(mgr);
}
#endif

#if 1
TEST(TCP_DUPKT_FILTER_ENABLE, SKIP_FILTER)
{
    struct packet pkt;
    struct session *sess = NULL;
    struct session_manager *mgr = NULL;
    const struct layer_record *ipv4_layer;
    const struct ip *hdr;
    char tcp_pkt_c2s_syn_retransmission[1500] = {0};

    timestamp_update();

    mgr = session_manager_create(&config);
    EXPECT_TRUE(mgr != NULL);

    // C2S SYN Packet
    printf("=> packet parse: TCP C2S SYN packet\n");
    packet_parse(&pkt, (const char *)tcp_pkt1_c2s_syn, sizeof(tcp_pkt1_c2s_syn));
    printf("<= packet parse\n\n");
    sess = session_manager_update_session(mgr, &pkt);
    EXPECT_TRUE(sess);
    EXPECT_TRUE(session_get_dup_traffic_flag(sess) == DUP_TRAFFIC_NO);
    __session_dispatch(sess);

    // C2S SYN retransmission Packet
    printf("=> packet parse: TCP C2S SYN retransmission packet\n");
    memcpy(tcp_pkt_c2s_syn_retransmission, tcp_pkt1_c2s_syn, sizeof(tcp_pkt1_c2s_syn));
    packet_parse(&pkt, (const char *)tcp_pkt_c2s_syn_retransmission, sizeof(tcp_pkt1_c2s_syn));
    ipv4_layer = packet_get_innermost_layer(&pkt, LAYER_TYPE_IPV4);
    EXPECT_TRUE(ipv4_layer);
    hdr = (const struct ip *)ipv4_layer->hdr_ptr;
    ipv4_hdr_set_ipid((struct ip *)hdr, 0x1234);
    printf("<= packet parse\n\n");
    sess = session_manager_update_session(mgr, &pkt);
    EXPECT_TRUE(sess);
    EXPECT_TRUE(session_get_dup_traffic_flag(sess) == DUP_TRAFFIC_NO);
    __session_dispatch(sess);

    // C2S SYN retransmission Packet
    printf("=> packet parse: TCP C2S SYN retransmission packet\n");
    memcpy(tcp_pkt_c2s_syn_retransmission, tcp_pkt1_c2s_syn, sizeof(tcp_pkt1_c2s_syn));
    packet_parse(&pkt, (const char *)tcp_pkt_c2s_syn_retransmission, sizeof(tcp_pkt1_c2s_syn));
    ipv4_layer = packet_get_innermost_layer(&pkt, LAYER_TYPE_IPV4);
    EXPECT_TRUE(ipv4_layer);
    hdr = (const struct ip *)ipv4_layer->hdr_ptr;
    ipv4_hdr_set_ipid((struct ip *)hdr, 0x1235);
    printf("<= packet parse\n\n");
    sess = session_manager_update_session(mgr, &pkt);
    EXPECT_TRUE(sess);
    EXPECT_TRUE(session_get_dup_traffic_flag(sess) == DUP_TRAFFIC_NO);
    __session_dispatch(sess);

    // C2S SYN dup Packet
    printf("=> packet parse: TCP C2S SYN dup packet\n");
    packet_parse(&pkt, (const char *)tcp_pkt1_c2s_syn, sizeof(tcp_pkt1_c2s_syn));
    printf("<= packet parse\n\n");
    sess = session_manager_update_session(mgr, &pkt);
    EXPECT_TRUE(sess);
    __session_dispatch(sess);

    __session_manager_check_counter(mgr, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    __session_manager_wait(mgr, CLOSING_BY_TIMEOUT);
    __session_manager_check_counter(mgr, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);

    session_manager_destroy(mgr);
}
#endif

#if 1
TEST(TCP_DUPKT_FILTER_DISABLE, C2S_DUPKT)
{
    struct packet pkt;
    struct session *sess = NULL;
    struct session_manager *mgr = NULL;
    struct session_manager_config _config;
    memcpy(&_config, &config, sizeof(struct session_manager_config));
    _config.tcp_dupkt_filter_enable = 0;

    timestamp_update();

    mgr = session_manager_create(&_config);
    EXPECT_TRUE(mgr != NULL);

    // C2S SYN Packet
    printf("=> packet parse: TCP C2S SYN packet\n");
    packet_parse(&pkt, (const char *)tcp_pkt1_c2s_syn, sizeof(tcp_pkt1_c2s_syn));
    printf("<= packet parse\n\n");
    sess = session_manager_update_session(mgr, &pkt);
    EXPECT_TRUE(sess);
    EXPECT_TRUE(session_get_dup_traffic_flag(sess) == DUP_TRAFFIC_NO);
    __session_dispatch(sess);

    // C2S SYN dup Packet
    printf("=> packet parse: TCP C2S SYN dup packet\n");
    packet_parse(&pkt, (const char *)tcp_pkt1_c2s_syn, sizeof(tcp_pkt1_c2s_syn));
    printf("<= packet parse\n\n");
    sess = session_manager_update_session(mgr, &pkt);
    EXPECT_TRUE(sess);
    __session_dispatch(sess);

    // C2S SYN retransmission Packet
    printf("=> packet parse: TCP C2S SYN retransmission packet\n");
    char tcp_pkt_c2s_syn_retransmission[1500] = {0};
    memcpy(tcp_pkt_c2s_syn_retransmission, tcp_pkt1_c2s_syn, sizeof(tcp_pkt1_c2s_syn));
    packet_parse(&pkt, (const char *)tcp_pkt_c2s_syn_retransmission, sizeof(tcp_pkt1_c2s_syn));
    const struct layer_record *ipv4_layer = packet_get_innermost_layer(&pkt, LAYER_TYPE_IPV4);
    EXPECT_TRUE(ipv4_layer);
    const struct ip *hdr = (const struct ip *)ipv4_layer->hdr_ptr;
    ipv4_hdr_set_ipid((struct ip *)hdr, 0x1234);
    printf("<= packet parse\n\n");
    sess = session_manager_update_session(mgr, &pkt);
    EXPECT_TRUE(sess);
    EXPECT_TRUE(session_get_dup_traffic_flag(sess) == DUP_TRAFFIC_NO);
    __session_dispatch(sess);

    __session_manager_check_counter(mgr, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    __session_manager_wait(mgr, CLOSING_BY_TIMEOUT);
    __session_manager_check_counter(mgr, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);

    session_manager_destroy(mgr);
}
#endif

#if 1
TEST(TCP_DUPKT_FILTER_DISABLE, S2C_DUP)
{
    struct packet pkt;
    struct session *sess = NULL;
    struct session_manager *mgr = NULL;
    struct session_manager_config _config;
    memcpy(&_config, &config, sizeof(struct session_manager_config));
    _config.tcp_dupkt_filter_enable = 0;

    timestamp_update();

    mgr = session_manager_create(&_config);
    EXPECT_TRUE(mgr != NULL);

    // S2C SYNACK Packet
    printf("=> packet parse: TCP S2C SYNACK packet\n");
    packet_parse(&pkt, (const char *)tcp_pkt2_s2c_syn_ack, sizeof(tcp_pkt2_s2c_syn_ack));
    printf("<= packet parse\n\n");
    sess = session_manager_update_session(mgr, &pkt);
    EXPECT_TRUE(sess);
    EXPECT_TRUE(session_get_dup_traffic_flag(sess) == DUP_TRAFFIC_NO);
    __session_dispatch(sess);

    // S2C SYNACK dup Packet
    printf("=> packet parse: TCP S2C SYNACK dup packet\n");
    packet_parse(&pkt, (const char *)tcp_pkt2_s2c_syn_ack, sizeof(tcp_pkt2_s2c_syn_ack));
    printf("<= packet parse\n\n");
    sess = session_manager_update_session(mgr, &pkt);
    EXPECT_TRUE(sess);
    __session_dispatch(sess);

    // S2C SYNACK retransmission Packet
    printf("=> packet parse: TCP S2C SYNACK retransmission packet\n");
    char tcp_pkt_s2c_synack_retransmission[1500] = {0};
    memcpy(tcp_pkt_s2c_synack_retransmission, tcp_pkt2_s2c_syn_ack, sizeof(tcp_pkt2_s2c_syn_ack));
    packet_parse(&pkt, (const char *)tcp_pkt_s2c_synack_retransmission, sizeof(tcp_pkt2_s2c_syn_ack));
    const struct layer_record *ipv4_layer = packet_get_innermost_layer(&pkt, LAYER_TYPE_IPV4);
    EXPECT_TRUE(ipv4_layer);
    const struct ip *hdr = (const struct ip *)ipv4_layer->hdr_ptr;
    ipv4_hdr_set_ipid((struct ip *)hdr, 0x1234);
    printf("<= packet parse\n\n");
    sess = session_manager_update_session(mgr, &pkt);
    EXPECT_TRUE(sess);
    EXPECT_TRUE(session_get_dup_traffic_flag(sess) == DUP_TRAFFIC_NO);
    __session_dispatch(sess);

    __session_manager_check_counter(mgr, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    __session_manager_wait(mgr, CLOSING_BY_TIMEOUT);
    __session_manager_check_counter(mgr, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);

    session_manager_destroy(mgr);
}
#endif

int main(int argc, char **argv)
{
    ::testing::InitGoogleTest(&argc, argv);
    return RUN_ALL_TESTS();
}
