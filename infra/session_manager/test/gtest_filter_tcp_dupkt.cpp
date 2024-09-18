#include <gtest/gtest.h>

#include "packet_internal.h"
#include "packet_parser.h"
#include "session_internal.h"
#include "default_config.h"
#include "test_packets.h"

static void packet_set_ip_id(struct packet *pkt, uint16_t ip_id)
{
    const struct layer_private *ipv4_layer = packet_get_innermost_layer(pkt, LAYER_PROTO_IPV4);
    EXPECT_TRUE(ipv4_layer);
    struct ip *hdr = (struct ip *)ipv4_layer->hdr_ptr;
    hdr->ip_id = htons(ip_id);
}

#if 1
TEST(TCP_DUPKT_FILTER_ENABLE, SYN_DUP)
{
    struct packet pkt;
    struct session *sess = NULL;
    struct session_manager_runtime *sess_mgr_rt = NULL;
    struct session_manager_stat *sess_mgr_stat = NULL;

    sess_mgr_rt = session_manager_runtime_new(&sess_mgr_cfg, 1);
    EXPECT_TRUE(sess_mgr_rt != NULL);

    // C2S SYN Packet
    printf("\n=> Packet Parse: TCP C2S SYN packet\n");
    memset(&pkt, 0, sizeof(pkt));
    packet_parse(&pkt, (const char *)tcp_pkt1_c2s_syn, sizeof(tcp_pkt1_c2s_syn));
    printf("<= Packet Parse: done\n\n");

    // lookup session
    EXPECT_TRUE(session_manager_runtime_lookup_session_by_packet(sess_mgr_rt, &pkt) == NULL);
    // new session
    sess = session_manager_runtime_new_session(sess_mgr_rt, &pkt, 1);
    EXPECT_TRUE(sess);
    EXPECT_TRUE(session_has_duplicate_traffic(sess) == 0);
    sess_mgr_stat = session_manager_runtime_get_stat(sess_mgr_rt);
    EXPECT_TRUE(sess_mgr_stat);
    EXPECT_TRUE(sess_mgr_stat->tcp_pkts_bypass_duplicated == 0);

    // C2S SYN dup Packet
    printf("\n=> Packet Parse: TCP C2S SYN dup packet\n");
    memset(&pkt, 0, sizeof(pkt));
    packet_parse(&pkt, (const char *)tcp_pkt1_c2s_syn, sizeof(tcp_pkt1_c2s_syn));
    printf("<= Packet Parse: done\n\n");

    // lookup session
    sess = session_manager_runtime_lookup_session_by_packet(sess_mgr_rt, &pkt);
    EXPECT_TRUE(sess);
    // update session
    EXPECT_TRUE(session_manager_runtime_update_session(sess_mgr_rt, sess, &pkt, 2) == -1);
    EXPECT_TRUE(session_has_duplicate_traffic(sess) == 1);
    sess_mgr_stat = session_manager_runtime_get_stat(sess_mgr_rt);
    EXPECT_TRUE(sess_mgr_stat);
    EXPECT_TRUE(sess_mgr_stat->tcp_pkts_bypass_duplicated == 1);

    // C2S SYN retransmission Packet
    printf("\n=> Packet Parse: TCP C2S SYN retransmission packet\n");
    char syn_retransmission[1500] = {0};
    memcpy(syn_retransmission, tcp_pkt1_c2s_syn, sizeof(tcp_pkt1_c2s_syn));
    memset(&pkt, 0, sizeof(pkt));
    packet_parse(&pkt, (const char *)syn_retransmission, sizeof(tcp_pkt1_c2s_syn));
    packet_set_ip_id(&pkt, 0x1234);
    printf("<= Packet Parse: done\n\n");

    // lookup session
    sess = session_manager_runtime_lookup_session_by_packet(sess_mgr_rt, &pkt);
    EXPECT_TRUE(sess);
    // update session
    EXPECT_TRUE(session_manager_runtime_update_session(sess_mgr_rt, sess, &pkt, 3) == 0);
    EXPECT_TRUE(session_has_duplicate_traffic(sess) == 1);
    sess_mgr_stat = session_manager_runtime_get_stat(sess_mgr_rt);
    EXPECT_TRUE(sess_mgr_stat);
    EXPECT_TRUE(sess_mgr_stat->tcp_pkts_bypass_duplicated == 1);

    session_manager_runtime_free(sess_mgr_rt);
}
#endif

#if 1
TEST(TCP_DUPKT_FILTER_ENABLE, SYNACK_DUP)
{
    struct packet pkt;
    struct session *sess = NULL;
    struct session_manager_runtime *sess_mgr_rt = NULL;
    struct session_manager_stat *sess_mgr_stat = NULL;

    sess_mgr_rt = session_manager_runtime_new(&sess_mgr_cfg, 1);
    EXPECT_TRUE(sess_mgr_rt != NULL);

    // S2C SYNACK Packet
    printf("\n=> Packet Parse: TCP S2C SYNACK packet\n");
    memset(&pkt, 0, sizeof(pkt));
    packet_parse(&pkt, (const char *)tcp_pkt2_s2c_syn_ack, sizeof(tcp_pkt2_s2c_syn_ack));
    printf("<= Packet Parse: done\n\n");

    // lookup session
    EXPECT_TRUE(session_manager_runtime_lookup_session_by_packet(sess_mgr_rt, &pkt) == NULL);
    // new session
    sess = session_manager_runtime_new_session(sess_mgr_rt, &pkt, 1);
    EXPECT_TRUE(sess);
    EXPECT_TRUE(session_has_duplicate_traffic(sess) == 0);
    sess_mgr_stat = session_manager_runtime_get_stat(sess_mgr_rt);
    EXPECT_TRUE(sess_mgr_stat);
    EXPECT_TRUE(sess_mgr_stat->tcp_pkts_bypass_duplicated == 0);

    // S2C SYNACK dup Packet
    printf("\n=> Packet Parse: TCP S2C SYNACK dup packet\n");
    memset(&pkt, 0, sizeof(pkt));
    packet_parse(&pkt, (const char *)tcp_pkt2_s2c_syn_ack, sizeof(tcp_pkt2_s2c_syn_ack));
    printf("<= Packet Parse: done\n\n");

    // lookup session
    sess = session_manager_runtime_lookup_session_by_packet(sess_mgr_rt, &pkt);
    EXPECT_TRUE(sess);
    // update session
    EXPECT_TRUE(session_manager_runtime_update_session(sess_mgr_rt, sess, &pkt, 2) == -1);
    EXPECT_TRUE(session_has_duplicate_traffic(sess) == 1);
    sess_mgr_stat = session_manager_runtime_get_stat(sess_mgr_rt);
    EXPECT_TRUE(sess_mgr_stat);
    EXPECT_TRUE(sess_mgr_stat->tcp_pkts_bypass_duplicated == 1);

    // S2C SYNACK retransmission Packet
    printf("\n=> Packet Parse: TCP S2C SYNACK retransmission packet\n");
    char synack_retransmission[1500] = {0};
    memcpy(synack_retransmission, tcp_pkt2_s2c_syn_ack, sizeof(tcp_pkt2_s2c_syn_ack));
    memset(&pkt, 0, sizeof(pkt));
    packet_parse(&pkt, (const char *)synack_retransmission, sizeof(tcp_pkt2_s2c_syn_ack));
    packet_set_ip_id(&pkt, 0x1234);
    printf("<= Packet Parse: done\n\n");

    // lookup session
    sess = session_manager_runtime_lookup_session_by_packet(sess_mgr_rt, &pkt);
    EXPECT_TRUE(sess);
    // update session
    EXPECT_TRUE(session_manager_runtime_update_session(sess_mgr_rt, sess, &pkt, 3) == 0);
    EXPECT_TRUE(session_has_duplicate_traffic(sess) == 1);
    sess_mgr_stat = session_manager_runtime_get_stat(sess_mgr_rt);
    EXPECT_TRUE(sess_mgr_stat);
    EXPECT_TRUE(sess_mgr_stat->tcp_pkts_bypass_duplicated == 1);

    session_manager_runtime_free(sess_mgr_rt);
}
#endif

#if 1
TEST(TCP_DUPKT_FILTER_ENABLE, SKIP)
{
    struct packet pkt;
    struct session *sess = NULL;
    struct session_manager_runtime *sess_mgr_rt = NULL;
    struct session_manager_stat *sess_mgr_stat = NULL;
    char syn_retransmission[1500] = {0};

    sess_mgr_rt = session_manager_runtime_new(&sess_mgr_cfg, 1);
    EXPECT_TRUE(sess_mgr_rt != NULL);

    // C2S SYN Packet
    printf("\n=> Packet Parse: TCP C2S SYN packet\n");
    memset(&pkt, 0, sizeof(pkt));
    packet_parse(&pkt, (const char *)tcp_pkt1_c2s_syn, sizeof(tcp_pkt1_c2s_syn));
    printf("<= Packet Parse: done\n\n");

    // lookup session
    EXPECT_TRUE(session_manager_runtime_lookup_session_by_packet(sess_mgr_rt, &pkt) == NULL);
    // new session
    sess = session_manager_runtime_new_session(sess_mgr_rt, &pkt, 1);
    EXPECT_TRUE(sess);
    EXPECT_TRUE(session_has_duplicate_traffic(sess) == 0);
    sess_mgr_stat = session_manager_runtime_get_stat(sess_mgr_rt);
    EXPECT_TRUE(sess_mgr_stat);
    EXPECT_TRUE(sess_mgr_stat->tcp_pkts_bypass_duplicated == 0);

    // C2S SYN retransmission Packet
    printf("\n=> Packet Parse: TCP C2S SYN retransmission packet\n");
    memcpy(syn_retransmission, tcp_pkt1_c2s_syn, sizeof(tcp_pkt1_c2s_syn));
    memset(&pkt, 0, sizeof(pkt));
    packet_parse(&pkt, (const char *)syn_retransmission, sizeof(tcp_pkt1_c2s_syn));
    packet_set_ip_id(&pkt, 0x1234);
    printf("<= Packet Parse: done\n\n");

    // lookup session
    sess = session_manager_runtime_lookup_session_by_packet(sess_mgr_rt, &pkt);
    EXPECT_TRUE(sess);
    // update session
    EXPECT_TRUE(session_manager_runtime_update_session(sess_mgr_rt, sess, &pkt, 2) == 0);
    EXPECT_TRUE(session_has_duplicate_traffic(sess) == 0);
    sess_mgr_stat = session_manager_runtime_get_stat(sess_mgr_rt);
    EXPECT_TRUE(sess_mgr_stat);
    EXPECT_TRUE(sess_mgr_stat->tcp_pkts_bypass_duplicated == 0);

    // C2S SYN retransmission Packet
    printf("\n=> Packet Parse: TCP C2S SYN retransmission packet\n");
    memcpy(syn_retransmission, tcp_pkt1_c2s_syn, sizeof(tcp_pkt1_c2s_syn));
    memset(&pkt, 0, sizeof(pkt));
    packet_parse(&pkt, (const char *)syn_retransmission, sizeof(tcp_pkt1_c2s_syn));
    packet_set_ip_id(&pkt, 0x1235);
    printf("<= Packet Parse: done\n\n");

    // lookup session
    sess = session_manager_runtime_lookup_session_by_packet(sess_mgr_rt, &pkt);
    EXPECT_TRUE(sess);
    // update session
    EXPECT_TRUE(session_manager_runtime_update_session(sess_mgr_rt, sess, &pkt, 3) == 0);
    EXPECT_TRUE(session_has_duplicate_traffic(sess) == 0);
    sess_mgr_stat = session_manager_runtime_get_stat(sess_mgr_rt);
    EXPECT_TRUE(sess_mgr_stat);
    EXPECT_TRUE(sess_mgr_stat->tcp_pkts_bypass_duplicated == 0);

    // C2S SYN dup Packet
    printf("\n=> Packet Parse: TCP C2S SYN dup packet\n");
    memset(&pkt, 0, sizeof(pkt));
    packet_parse(&pkt, (const char *)tcp_pkt1_c2s_syn, sizeof(tcp_pkt1_c2s_syn));
    printf("<= Packet Parse: done\n\n");

    // lookup session
    sess = session_manager_runtime_lookup_session_by_packet(sess_mgr_rt, &pkt);
    EXPECT_TRUE(sess);
    // update session
    EXPECT_TRUE(session_manager_runtime_update_session(sess_mgr_rt, sess, &pkt, 3) == 0);
    EXPECT_TRUE(session_has_duplicate_traffic(sess) == 0);
    sess_mgr_stat = session_manager_runtime_get_stat(sess_mgr_rt);
    EXPECT_TRUE(sess_mgr_stat);
    EXPECT_TRUE(sess_mgr_stat->tcp_pkts_bypass_duplicated == 0);

    session_manager_runtime_free(sess_mgr_rt);
}
#endif

#if 1
TEST(TCP_DUPKT_FILTER_DISABLE, SYN_DUP)
{
    struct packet pkt;
    struct session *sess = NULL;
    struct session_manager_runtime *sess_mgr_rt = NULL;
    struct session_manager_stat *sess_mgr_stat = NULL;
    struct session_manager_config _cfg;
    memcpy(&_cfg, &sess_mgr_cfg, sizeof(struct session_manager_config));
    _cfg.duplicated_packet_bloom_filter.enable = 0;

    sess_mgr_rt = session_manager_runtime_new(&_cfg, 1);
    EXPECT_TRUE(sess_mgr_rt != NULL);

    // C2S SYN Packet
    printf("\n=> Packet Parse: TCP C2S SYN packet\n");
    memset(&pkt, 0, sizeof(pkt));
    packet_parse(&pkt, (const char *)tcp_pkt1_c2s_syn, sizeof(tcp_pkt1_c2s_syn));
    printf("<= Packet Parse: done\n\n");

    // lookup session
    EXPECT_TRUE(session_manager_runtime_lookup_session_by_packet(sess_mgr_rt, &pkt) == NULL);
    // new session
    sess = session_manager_runtime_new_session(sess_mgr_rt, &pkt, 1);
    EXPECT_TRUE(sess);
    EXPECT_TRUE(session_has_duplicate_traffic(sess) == 0);
    sess_mgr_stat = session_manager_runtime_get_stat(sess_mgr_rt);
    EXPECT_TRUE(sess_mgr_stat);
    EXPECT_TRUE(sess_mgr_stat->tcp_pkts_bypass_duplicated == 0);

    // C2S SYN dup Packet
    printf("\n=> Packet Parse: TCP C2S SYN dup packet\n");
    memset(&pkt, 0, sizeof(pkt));
    packet_parse(&pkt, (const char *)tcp_pkt1_c2s_syn, sizeof(tcp_pkt1_c2s_syn));
    printf("<= Packet Parse: done\n\n");

    // lookup session
    sess = session_manager_runtime_lookup_session_by_packet(sess_mgr_rt, &pkt);
    EXPECT_TRUE(sess);
    // update session
    EXPECT_TRUE(session_manager_runtime_update_session(sess_mgr_rt, sess, &pkt, 2) == 0);
    EXPECT_TRUE(session_has_duplicate_traffic(sess) == 0);
    sess_mgr_stat = session_manager_runtime_get_stat(sess_mgr_rt);
    EXPECT_TRUE(sess_mgr_stat);
    EXPECT_TRUE(sess_mgr_stat->tcp_pkts_bypass_duplicated == 0);

    session_manager_runtime_free(sess_mgr_rt);
}
#endif

#if 1
TEST(TCP_DUPKT_FILTER_DISABLE, SYNACK_DUP)
{
    struct packet pkt;
    struct session *sess = NULL;
    struct session_manager_runtime *sess_mgr_rt = NULL;
    struct session_manager_stat *sess_mgr_stat = NULL;
    struct session_manager_config _cfg;
    memcpy(&_cfg, &sess_mgr_cfg, sizeof(struct session_manager_config));
    _cfg.duplicated_packet_bloom_filter.enable = 0;

    sess_mgr_rt = session_manager_runtime_new(&_cfg, 1);
    EXPECT_TRUE(sess_mgr_rt != NULL);

    // S2C SYNACK Packet
    printf("\n=> Packet Parse: TCP S2C SYNACK packet\n");
    memset(&pkt, 0, sizeof(pkt));
    packet_parse(&pkt, (const char *)tcp_pkt2_s2c_syn_ack, sizeof(tcp_pkt2_s2c_syn_ack));
    printf("<= Packet Parse: done\n\n");

    // lookup session
    EXPECT_TRUE(session_manager_runtime_lookup_session_by_packet(sess_mgr_rt, &pkt) == NULL);
    // new session
    sess = session_manager_runtime_new_session(sess_mgr_rt, &pkt, 1);
    EXPECT_TRUE(sess);
    EXPECT_TRUE(session_has_duplicate_traffic(sess) == 0);
    sess_mgr_stat = session_manager_runtime_get_stat(sess_mgr_rt);
    EXPECT_TRUE(sess_mgr_stat);
    EXPECT_TRUE(sess_mgr_stat->tcp_pkts_bypass_duplicated == 0);

    // S2C SYNACK dup Packet
    printf("\n=> Packet Parse: TCP S2C SYNACK dup packet\n");
    memset(&pkt, 0, sizeof(pkt));
    packet_parse(&pkt, (const char *)tcp_pkt2_s2c_syn_ack, sizeof(tcp_pkt2_s2c_syn_ack));
    printf("<= Packet Parse: done\n\n");

    // lookup session
    sess = session_manager_runtime_lookup_session_by_packet(sess_mgr_rt, &pkt);
    EXPECT_TRUE(sess);
    // update session
    EXPECT_TRUE(session_manager_runtime_update_session(sess_mgr_rt, sess, &pkt, 2) == 0);
    EXPECT_TRUE(session_has_duplicate_traffic(sess) == 0);
    sess_mgr_stat = session_manager_runtime_get_stat(sess_mgr_rt);
    EXPECT_TRUE(sess_mgr_stat);
    EXPECT_TRUE(sess_mgr_stat->tcp_pkts_bypass_duplicated == 0);

    session_manager_runtime_free(sess_mgr_rt);
}
#endif

int main(int argc, char **argv)
{
    ::testing::InitGoogleTest(&argc, argv);
    return RUN_ALL_TESTS();
}