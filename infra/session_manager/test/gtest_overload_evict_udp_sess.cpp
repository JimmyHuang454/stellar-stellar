#include <gtest/gtest.h>

#include "utils_internal.h"
#include "packet_internal.h"
#include "packet_parser.h"
#include "session_internal.h"
#include "default_config.h"
#include "test_packets.h"

static void packet_set_ip_src_addr(struct packet *pkt, uint32_t addr)
{
    const struct layer_private *ipv4_layer = packet_get_innermost_layer(pkt, LAYER_PROTO_IPV4);
    EXPECT_TRUE(ipv4_layer);
    struct ip *hdr = (struct ip *)ipv4_layer->hdr_ptr;
    hdr->ip_src.s_addr = htonl(addr);
}

#if 1
TEST(UDP_OVERLOAD, EVICT_OLD_SESS)
{
    struct packet pkt;
    struct session *sess = NULL;
    struct session_manager_runtime *sess_mgr_rt = NULL;
    struct session_manager_stat *sess_mgr_stat = NULL;
    struct session_manager_config _cfg;
    memcpy(&_cfg, &sess_mgr_cfg, sizeof(struct session_manager_config));
    _cfg.tcp_session_max = RX_BURST_MAX * 2;
    _cfg.udp_session_max = RX_BURST_MAX * 2;

    sess_mgr_rt = session_manager_runtime_new(&_cfg, 1);
    EXPECT_TRUE(sess_mgr_rt != NULL);

    // C2S REQ Packet
    printf("\n=> Packet Parse: UDP C2S REQ packet\n");
    memset(&pkt, 0, sizeof(pkt));
    packet_parse(&pkt, (const char *)udp_pkt1_dns_req, sizeof(udp_pkt1_dns_req));
    printf("<= Packet Parse: done\n\n");

    // new session
    for (uint32_t i = 0; i < _cfg.udp_session_max; i++)
    {
        packet_set_ip_src_addr(&pkt, i);
        EXPECT_TRUE(session_manager_runtime_new_session(sess_mgr_rt, &pkt, 1));
    }
    printf("=> Session Manager: after add %lu new sessions\n", _cfg.udp_session_max);
    sess_mgr_stat = session_manager_runtime_get_stat(sess_mgr_rt);
    EXPECT_TRUE(sess_mgr_stat);
    EXPECT_TRUE(sess_mgr_stat->udp_sess_used == _cfg.udp_session_max);
    EXPECT_TRUE(sess_mgr_stat->udp_sess_opening == RX_BURST_MAX);
    EXPECT_TRUE(sess_mgr_stat->udp_sess_active == 0);
    EXPECT_TRUE(sess_mgr_stat->udp_sess_closing == 0);
    EXPECT_TRUE(sess_mgr_stat->udp_sess_closed == RX_BURST_MAX); // have evicted, have't free
    EXPECT_TRUE(sess_mgr_stat->udp_sess_evicted == RX_BURST_MAX);
    EXPECT_TRUE(sess_mgr_stat->udp_pkts_bypass_table_full == 0);
    EXPECT_TRUE(sess_mgr_stat->udp_pkts_bypass_session_evicted == 0);

    // evicted session
    while (1)
    {
        sess = session_manager_runtime_get_evicted_session(sess_mgr_rt);
        if (sess)
        {
            session_manager_runtime_free_session(sess_mgr_rt, sess);
        }
        else
        {
            break;
        }
    }

    for (uint32_t i = 0; i < RX_BURST_MAX; i++)
    {
        packet_set_ip_src_addr(&pkt, i);
        EXPECT_TRUE(session_manager_runtime_lookup_session_by_packet(sess_mgr_rt, &pkt) == NULL);
        EXPECT_TRUE(session_manager_runtime_new_session(sess_mgr_rt, &pkt, 1) == NULL); // hit evicted session, can't renew session
    }
    printf("=> Session Manager: after readd %d evicted sessions\n", RX_BURST_MAX);
    sess_mgr_stat = session_manager_runtime_get_stat(sess_mgr_rt);
    EXPECT_TRUE(sess_mgr_stat);
    EXPECT_TRUE(sess_mgr_stat->udp_sess_used == RX_BURST_MAX);
    EXPECT_TRUE(sess_mgr_stat->udp_sess_opening == RX_BURST_MAX);
    EXPECT_TRUE(sess_mgr_stat->udp_sess_active == 0);
    EXPECT_TRUE(sess_mgr_stat->udp_sess_closing == 0);
    EXPECT_TRUE(sess_mgr_stat->udp_sess_closed == 0);
    EXPECT_TRUE(sess_mgr_stat->udp_sess_evicted == RX_BURST_MAX);
    EXPECT_TRUE(sess_mgr_stat->udp_pkts_bypass_table_full == 0);
    EXPECT_TRUE(sess_mgr_stat->udp_pkts_bypass_session_evicted == RX_BURST_MAX);

    // evicted session timeout
    packet_set_ip_src_addr(&pkt, 0);
    EXPECT_TRUE(session_manager_runtime_lookup_session_by_packet(sess_mgr_rt, &pkt) == NULL);
    EXPECT_TRUE(session_manager_runtime_new_session(sess_mgr_rt, &pkt, 1 + _cfg.evicted_session_bloom_filter.time_window_ms));
    printf("=> Session Manager: after evicted session timeout\n");
    sess_mgr_stat = session_manager_runtime_get_stat(sess_mgr_rt);
    EXPECT_TRUE(sess_mgr_stat);
    EXPECT_TRUE(sess_mgr_stat->udp_sess_used == RX_BURST_MAX + 1);
    EXPECT_TRUE(sess_mgr_stat->udp_sess_opening == RX_BURST_MAX);
    EXPECT_TRUE(sess_mgr_stat->udp_sess_active == 0);
    EXPECT_TRUE(sess_mgr_stat->udp_sess_closing == 0);
    EXPECT_TRUE(sess_mgr_stat->udp_sess_closed == 1); // have evicted, have't free
    EXPECT_TRUE(sess_mgr_stat->udp_sess_evicted == RX_BURST_MAX + 1);
    EXPECT_TRUE(sess_mgr_stat->udp_pkts_bypass_table_full == 0);
    EXPECT_TRUE(sess_mgr_stat->udp_pkts_bypass_session_evicted == RX_BURST_MAX);

    session_manager_runtime_free(sess_mgr_rt);
}
#endif

#if 1
TEST(UDP_OVERLOAD, EVICT_NEW_SESS)
{
    struct packet pkt;
    struct session_manager_runtime *sess_mgr_rt = NULL;
    struct session_manager_stat *sess_mgr_stat = NULL;
    struct session_manager_config _cfg;
    memcpy(&_cfg, &sess_mgr_cfg, sizeof(struct session_manager_config));
    _cfg.tcp_session_max = RX_BURST_MAX * 2;
    _cfg.udp_session_max = RX_BURST_MAX * 2;
    _cfg.evict_old_on_udp_table_limit = 0;

    sess_mgr_rt = session_manager_runtime_new(&_cfg, 1);
    EXPECT_TRUE(sess_mgr_rt != NULL);

    // C2S REQ Packet
    printf("\n=> Packet Parse: UDP C2S REQ packet\n");
    memset(&pkt, 0, sizeof(pkt));
    packet_parse(&pkt, (const char *)udp_pkt1_dns_req, sizeof(udp_pkt1_dns_req));
    printf("<= Packet Parse: done\n\n");

    // new session
    for (uint32_t i = 0; i < _cfg.udp_session_max; i++)
    {
        packet_set_ip_src_addr(&pkt, i);
        EXPECT_TRUE(session_manager_runtime_new_session(sess_mgr_rt, &pkt, 1));
    }
    printf("=> Session Manager: after add %lu new sessions\n", _cfg.udp_session_max);
    sess_mgr_stat = session_manager_runtime_get_stat(sess_mgr_rt);
    EXPECT_TRUE(sess_mgr_stat);
    EXPECT_TRUE(sess_mgr_stat->udp_sess_used == _cfg.udp_session_max);
    EXPECT_TRUE(sess_mgr_stat->udp_sess_opening == _cfg.udp_session_max);
    EXPECT_TRUE(sess_mgr_stat->udp_sess_active == 0);
    EXPECT_TRUE(sess_mgr_stat->udp_sess_closing == 0);
    EXPECT_TRUE(sess_mgr_stat->udp_sess_closed == 0);
    EXPECT_TRUE(sess_mgr_stat->udp_sess_evicted == 0);
    EXPECT_TRUE(sess_mgr_stat->udp_pkts_bypass_table_full == 0);
    EXPECT_TRUE(sess_mgr_stat->udp_pkts_bypass_session_evicted == 0);

    // evicted session
    EXPECT_TRUE(session_manager_runtime_get_evicted_session(sess_mgr_rt) == NULL);

    // table full, evict new session
    for (uint32_t i = 0; i < RX_BURST_MAX; i++)
    {
        packet_set_ip_src_addr(&pkt, _cfg.udp_session_max + i);
        EXPECT_TRUE(session_manager_runtime_lookup_session_by_packet(sess_mgr_rt, &pkt) == NULL);
        EXPECT_TRUE(session_manager_runtime_new_session(sess_mgr_rt, &pkt, 1) == NULL);
    }
    printf("=> Session Manager: after readd %d evicted session\n", RX_BURST_MAX);
    sess_mgr_stat = session_manager_runtime_get_stat(sess_mgr_rt);
    EXPECT_TRUE(sess_mgr_stat);
    EXPECT_TRUE(sess_mgr_stat->udp_sess_used == _cfg.udp_session_max);
    EXPECT_TRUE(sess_mgr_stat->udp_sess_opening == _cfg.udp_session_max);
    EXPECT_TRUE(sess_mgr_stat->udp_sess_active == 0);
    EXPECT_TRUE(sess_mgr_stat->udp_sess_closing == 0);
    EXPECT_TRUE(sess_mgr_stat->udp_sess_closed == 0);
    EXPECT_TRUE(sess_mgr_stat->udp_sess_evicted == 0);
    EXPECT_TRUE(sess_mgr_stat->udp_pkts_bypass_table_full == RX_BURST_MAX);
    EXPECT_TRUE(sess_mgr_stat->udp_pkts_bypass_session_evicted == 0);

    session_manager_runtime_free(sess_mgr_rt);
}
#endif

int main(int argc, char **argv)
{
    ::testing::InitGoogleTest(&argc, argv);
    return RUN_ALL_TESTS();
}