#include <gtest/gtest.h>

#include "utils.h"
#include "packet_private.h"
#include "packet_parser.h"
#include "session_private.h"
#include "session_manager.h"
#include "test_packets.h"

struct session_manager_config cfg = {
    // max session number
    .max_tcp_session_num = RX_BURST_MAX * 2,
    .max_udp_session_num = RX_BURST_MAX * 2,

    // session overload
    .tcp_overload_evict_old_sess = 1, // 1: evict old session, 0: bypass new session
    .udp_overload_evict_old_sess = 1, // 1: evict old session, 0: bypass new session

    // tcp timeout
    .tcp_init_timeout_ms = 1,
    .tcp_handshake_timeout_ms = 2,
    .tcp_data_timeout_ms = 3,
    .tcp_half_closed_timeout_ms = 4,
    .tcp_time_wait_timeout_ms = 5,
    .tcp_discard_timeout_ms = 6,
    .tcp_unverified_rst_timeout_ms = 7,

    // udp timeout
    .udp_data_timeout_ms = 8,
    .udp_discard_timeout_ms = 0,

    // limit
    .session_expire_polling_interval_ms = 0,
    .session_expire_polling_limit = 1024,

    // duplicate packet filter
    .duplicated_packet_filter_enable = 1,
    .duplicated_packet_filter_capacity = 1000,
    .duplicated_packet_filter_timeout_ms = 10,
    .duplicated_packet_filter_error_rate = 0.0001,

    // evicted session filter
    .evicted_session_filter_enable = 1,
    .evicted_session_filter_capacity = 1000,
    .evicted_session_filter_timeout_ms = 10,
    .evicted_session_filter_error_rate = 0.0001,

    // TCP Reassembly
    .tcp_reassembly_enable = 1,
    .tcp_reassembly_max_timeout_ms = 60000,
    .tcp_reassembly_max_segments = 16,
};

static uint64_t session_id_generator(uint64_t now_ms __attribute__((unused)))
{
    static uint64_t count = 0;
    return (++count);
}

static void packet_set_ip_src_addr(struct packet *pkt, uint32_t addr)
{
    const struct layer_private *ipv4_layer = packet_get_innermost_layer(pkt, LAYER_PROTO_IPV4);
    EXPECT_TRUE(ipv4_layer);
    struct ip *hdr = (struct ip *)ipv4_layer->hdr_ptr;
    hdr->ip_src.s_addr = htonl(addr);
}

#if 1
TEST(TCP_OVERLOAD, EVICT_OLD_SESS)
{
    struct packet pkt;
    struct session_manager *mgr = NULL;
    struct session_manager_stat *stat = NULL;

    mgr = session_manager_new(&cfg, 1);
    EXPECT_TRUE(mgr != NULL);
    session_manager_set_session_id_generator(mgr, session_id_generator);

    // C2S SYN Packet
    printf("\n=> Packet Parse: TCP C2S SYN packet\n");
    memset(&pkt, 0, sizeof(pkt));
    packet_parse(&pkt, (const char *)tcp_pkt1_c2s_syn, sizeof(tcp_pkt1_c2s_syn));
    printf("<= Packet Parse: done\n\n");

    // new session
    for (uint32_t i = 0; i < cfg.max_tcp_session_num; i++)
    {
        packet_set_ip_src_addr(&pkt, i);
        EXPECT_TRUE(session_manager_new_session(mgr, &pkt, 1));
    }
    printf("=> Session Manager: after add %lu new sessions\n", cfg.max_tcp_session_num);
    stat = session_manager_stat(mgr);
    EXPECT_TRUE(stat);
    EXPECT_TRUE(stat->tcp_sess_used == cfg.max_tcp_session_num);
    EXPECT_TRUE(stat->tcp_sess_opening == RX_BURST_MAX);
    EXPECT_TRUE(stat->tcp_sess_active == 0);
    EXPECT_TRUE(stat->tcp_sess_closing == 0);
    EXPECT_TRUE(stat->tcp_sess_closed == RX_BURST_MAX); // have evicted, have't free
    EXPECT_TRUE(stat->tcp_sess_evicted == RX_BURST_MAX);
    EXPECT_TRUE(stat->tcp_pkts_bypass_table_full == 0);
    EXPECT_TRUE(stat->tcp_pkts_bypass_session_not_found == 0);

    session_manager_free(mgr);
}
#endif

#if 1
TEST(TCP_OVERLOAD, EVICT_NEW_SESS)
{
    struct packet pkt;
    struct session_manager *mgr = NULL;
    struct session_manager_stat *stat = NULL;
    struct session_manager_config _cfg;
    memcpy(&_cfg, &cfg, sizeof(struct session_manager_config));
    _cfg.tcp_overload_evict_old_sess = 0;

    mgr = session_manager_new(&_cfg, 1);
    EXPECT_TRUE(mgr != NULL);
    session_manager_set_session_id_generator(mgr, session_id_generator);

    // C2S SYN Packet
    printf("\n=> Packet Parse: TCP C2S SYN packet\n");
    memset(&pkt, 0, sizeof(pkt));
    packet_parse(&pkt, (const char *)tcp_pkt1_c2s_syn, sizeof(tcp_pkt1_c2s_syn));
    printf("<= Packet Parse: done\n\n");

    // new session
    for (uint32_t i = 0; i < cfg.max_tcp_session_num; i++)
    {
        packet_set_ip_src_addr(&pkt, i);
        EXPECT_TRUE(session_manager_new_session(mgr, &pkt, 1));
    }
    printf("=> Session Manager: after add %lu new sessions\n", cfg.max_tcp_session_num);
    stat = session_manager_stat(mgr);
    EXPECT_TRUE(stat);
    EXPECT_TRUE(stat->tcp_sess_used == cfg.max_tcp_session_num);
    EXPECT_TRUE(stat->tcp_sess_opening == cfg.max_tcp_session_num);
    EXPECT_TRUE(stat->tcp_sess_active == 0);
    EXPECT_TRUE(stat->tcp_sess_closing == 0);
    EXPECT_TRUE(stat->tcp_sess_closed == 0);
    EXPECT_TRUE(stat->tcp_sess_evicted == 0);
    EXPECT_TRUE(stat->tcp_pkts_bypass_table_full == 0);
    EXPECT_TRUE(stat->tcp_pkts_bypass_session_not_found == 0);

    // table full, evict new session
    for (uint32_t i = 0; i < RX_BURST_MAX; i++)
    {
        packet_set_ip_src_addr(&pkt, cfg.max_tcp_session_num + i);
        EXPECT_TRUE(session_manager_lookup_session_by_packet(mgr, &pkt) == NULL);
        EXPECT_TRUE(session_manager_new_session(mgr, &pkt, 1) == NULL);
    }
    printf("=> Session Manager: after evicte new session\n");
    stat = session_manager_stat(mgr);
    EXPECT_TRUE(stat);
    EXPECT_TRUE(stat->tcp_sess_used == cfg.max_tcp_session_num);
    EXPECT_TRUE(stat->tcp_sess_opening == cfg.max_tcp_session_num);
    EXPECT_TRUE(stat->tcp_sess_active == 0);
    EXPECT_TRUE(stat->tcp_sess_closing == 0);
    EXPECT_TRUE(stat->tcp_sess_closed == 0);
    EXPECT_TRUE(stat->tcp_sess_evicted == 0);
    EXPECT_TRUE(stat->tcp_pkts_bypass_table_full == RX_BURST_MAX);
    EXPECT_TRUE(stat->tcp_pkts_bypass_session_not_found == 0);

    session_manager_free(mgr);
}
#endif

int main(int argc, char **argv)
{
    ::testing::InitGoogleTest(&argc, argv);
    return RUN_ALL_TESTS();
}