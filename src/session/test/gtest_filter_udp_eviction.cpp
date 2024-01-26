#include "test_utils.h"

#if 1
TEST(UDP_EVICTION_FILTER_ENABLE, HIT_FILTER_THEN_EVICT_SESS)
{
    struct packet pkt;
    struct session *sess = NULL;
    struct session_manager *mgr = NULL;

    timestamp_update();

    mgr = session_manager_create(&config);
    EXPECT_TRUE(mgr != NULL);

    // C2S REQ Packet
    printf("=> packet parse: UDP C2S REQ packet\n");
    packet_parse(&pkt, (const char *)udp_pkt1_dns_req, sizeof(udp_pkt1_dns_req));
    printf("<= packet parse\n\n");
    sess = session_manager_update_session(mgr, &pkt);
    EXPECT_TRUE(sess);
    __session_dispatch(sess);

    // wait session timeout
    __session_manager_check_counter(mgr, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0);
    __session_manager_wait(mgr, CLOSING_BY_TIMEOUT);
    __session_manager_check_counter(mgr, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);

    // C2S REQ Packet
    printf("=> packet parse: UDP C2S REQ packet\n");
    packet_parse(&pkt, (const char *)udp_pkt1_dns_req, sizeof(udp_pkt1_dns_req));
    printf("<= packet parse\n\n");
    sess = session_manager_update_session(mgr, &pkt);
    EXPECT_TRUE(sess == NULL);
    __session_dispatch(sess);

    session_manager_destroy(mgr);
}
#endif

#if 1
TEST(UDP_EVICTION_FILTER_ENABLE, MISS_FILTER_THEN_NEW_SESS)
{
    struct packet pkt;
    struct session *sess = NULL;
    struct session_manager *mgr = NULL;
    struct session_manager_config _config;
    memcpy(&_config, &config, sizeof(struct session_manager_config));
    _config.udp_eviction_filter_timeout = 2;

    timestamp_update();

    mgr = session_manager_create(&_config);
    EXPECT_TRUE(mgr != NULL);

    // C2S REQ Packet
    printf("=> packet parse: UDP C2S REQ packet\n");
    packet_parse(&pkt, (const char *)udp_pkt1_dns_req, sizeof(udp_pkt1_dns_req));
    printf("<= packet parse\n\n");
    sess = session_manager_update_session(mgr, &pkt);
    EXPECT_TRUE(sess);
    __session_dispatch(sess);

    // wait session timeout
    __session_manager_check_counter(mgr, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0);
    __session_manager_wait(mgr, CLOSING_BY_TIMEOUT);
    __session_manager_check_counter(mgr, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);

    // wait udp eviction filter timeout
    sleep(_config.udp_eviction_filter_timeout);
    timestamp_update();

    // C2S REQ Packet
    printf("=> packet parse: UDP C2S REQ packet\n");
    packet_parse(&pkt, (const char *)udp_pkt1_dns_req, sizeof(udp_pkt1_dns_req));
    printf("<= packet parse\n\n");
    sess = session_manager_update_session(mgr, &pkt);
    EXPECT_TRUE(sess); // add new udp session
    __session_dispatch(sess);

    __session_manager_check_counter(mgr, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0);
    __session_manager_wait(mgr, CLOSING_BY_TIMEOUT);
    __session_manager_check_counter(mgr, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);

    session_manager_destroy(mgr);
}
#endif

#if 1
TEST(UDP_EVICTION_FILTER_DISABLE, MISS_FILTER_THEN_NEW_SESS)
{
    struct packet pkt;
    struct session *sess = NULL;
    struct session_manager *mgr = NULL;
    struct session_manager_config _config;
    memcpy(&_config, &config, sizeof(struct session_manager_config));
    _config.udp_eviction_filter_enable = 0;

    timestamp_update();

    mgr = session_manager_create(&_config);
    EXPECT_TRUE(mgr != NULL);

    // C2S REQ Packet
    printf("=> packet parse: UDP C2S REQ packet\n");
    packet_parse(&pkt, (const char *)udp_pkt1_dns_req, sizeof(udp_pkt1_dns_req));
    printf("<= packet parse\n\n");
    sess = session_manager_update_session(mgr, &pkt);
    EXPECT_TRUE(sess);
    __session_dispatch(sess);

    // wait session timeout
    __session_manager_check_counter(mgr, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0);
    __session_manager_wait(mgr, CLOSING_BY_TIMEOUT);
    __session_manager_check_counter(mgr, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);

    // C2S REQ Packet
    printf("=> packet parse: UDP C2S REQ packet\n");
    packet_parse(&pkt, (const char *)udp_pkt1_dns_req, sizeof(udp_pkt1_dns_req));
    printf("<= packet parse\n\n");
    sess = session_manager_update_session(mgr, &pkt);
    EXPECT_TRUE(sess); // add new udp session
    __session_dispatch(sess);

    __session_manager_check_counter(mgr, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0);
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
