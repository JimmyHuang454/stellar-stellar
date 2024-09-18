#include <gtest/gtest.h>

#include "tuple.h"
#include "packet_internal.h"
#include "packet_parser.h"
#include "session_internal.h"
#include "default_config.h"
#include "test_packets.h"

#if 1
TEST(TIMEOUT, TCP_TIMEOUT_DATA)
{
    struct packet pkt;
    struct session *sess = NULL;
    struct session_manager_runtime *sess_mgr_rt = NULL;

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

    // C2S DATA Packet
    printf("\n=> Packet Parse: TCP C2S DATA packet\n");
    memset(&pkt, 0, sizeof(pkt));
    packet_parse(&pkt, (const char *)tcp_pkt4_c2s_http_req, sizeof(tcp_pkt4_c2s_http_req));
    printf("<= Packet Parse: done\n\n");

    // lookup session
    sess = session_manager_runtime_lookup_session_by_packet(sess_mgr_rt, &pkt);
    EXPECT_TRUE(sess);
    // update session
    EXPECT_TRUE(session_manager_runtime_update_session(sess_mgr_rt, sess, &pkt, 2) == 0);

    // expire session
    EXPECT_TRUE(session_manager_runtime_get_expired_session(sess_mgr_rt, 2 + sess_mgr_cfg.tcp_timeout_ms.data) == NULL);
    sess = session_manager_runtime_get_expired_session(sess_mgr_rt, 2 + sess_mgr_cfg.tcp_timeout_ms.data + sess_mgr_cfg.tcp_timeout_ms.data);
    EXPECT_TRUE(sess);
    EXPECT_TRUE(session_get_current_state(sess) == SESSION_STATE_CLOSED);
    EXPECT_TRUE(session_get_closing_reason(sess) == CLOSING_BY_TIMEOUT);
    session_print(sess);
    // free session
    session_manager_runtime_free_session(sess_mgr_rt, sess);

    session_manager_runtime_free(sess_mgr_rt);
}
#endif

int main(int argc, char **argv)
{
    ::testing::InitGoogleTest(&argc, argv);
    return RUN_ALL_TESTS();
}
