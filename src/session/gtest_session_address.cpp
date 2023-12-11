#include <gtest/gtest.h>

#include "session_address.h"

#define SESSION_ADDRESS_IPV4_TCP(name)                                 \
    struct session_address name = {0};                                 \
    (name).layers[0].type = LAYER_IPV4;                                \
    (name).layers[0].tuple.ipv4.src.s_addr = inet_addr("192.168.1.2"); \
    (name).layers[0].tuple.ipv4.dst.s_addr = inet_addr("192.168.1.3"); \
    (name).layers[1].type = LAYER_TCP;                                 \
    (name).layers[1].tuple.tcp.src = htons(1234);                      \
    (name).layers[1].tuple.tcp.dst = htons(5678);                      \
    (name).used = 2;

#define SESSION_ADDRESS_IPV6_UDP(name)                                                    \
    struct session_address name = {0};                                                    \
    (name).layers[0].type = LAYER_IPV6;                                                   \
    inet_pton(AF_INET6, "2001:db8:0:0:0:ff00:42:8329", &(name).layers[0].tuple.ipv6.src); \
    inet_pton(AF_INET6, "2001:db8:0:0:0:ff00:42:832a", &(name).layers[0].tuple.ipv6.dst); \
    (name).layers[1].type = LAYER_UDP;                                                    \
    (name).layers[1].tuple.udp.src = htons(2345);                                         \
    (name).layers[1].tuple.udp.dst = htons(443);                                          \
    (name).used = 2;

#define SESSION_ADDRESS_IPV4_UDP_IPV6_TCP(name)                                           \
    struct session_address name = {0};                                                    \
    (name).layers[0].type = LAYER_IPV4;                                                   \
    (name).layers[0].tuple.ipv4.src.s_addr = inet_addr("192.168.1.2");                    \
    (name).layers[0].tuple.ipv4.dst.s_addr = inet_addr("192.168.1.3");                    \
    (name).layers[1].type = LAYER_UDP;                                                    \
    (name).layers[1].tuple.udp.src = htons(1234);                                         \
    (name).layers[1].tuple.udp.dst = htons(5678);                                         \
    (name).layers[2].type = LAYER_IPV6;                                                   \
    inet_pton(AF_INET6, "2001:db8:0:0:0:ff00:42:8329", &(name).layers[2].tuple.ipv6.src); \
    inet_pton(AF_INET6, "2001:db8:0:0:0:ff00:42:832a", &(name).layers[2].tuple.ipv6.dst); \
    (name).layers[3].type = LAYER_TCP;                                                    \
    (name).layers[3].tuple.tcp.src = htons(2345);                                         \
    (name).layers[3].tuple.tcp.dst = htons(443);                                          \
    (name).used = 4;

TEST(SESSION_ADDRESS, TOSTRING)
{
    char buff[256] = {0};

    SESSION_ADDRESS_IPV4_TCP(sess1_addr);
    SESSION_ADDRESS_IPV6_UDP(sess2_addr);
    SESSION_ADDRESS_IPV4_UDP_IPV6_TCP(sess3_addr);

    session_address_tostring(&sess1_addr, buff, sizeof(buff));
    EXPECT_STREQ(buff, "192.168.1.2-192.168.1.3/1234-5678/");
    session_address_tostring(&sess2_addr, buff, sizeof(buff));
    EXPECT_STREQ(buff, "2001:db8::ff00:42:8329-2001:db8::ff00:42:832a/2345-443/");
    session_address_tostring(&sess3_addr, buff, sizeof(buff));
    EXPECT_STREQ(buff, "192.168.1.2-192.168.1.3/1234-5678/2001:db8::ff00:42:8329-2001:db8::ff00:42:832a/2345-443/");
}

TEST(SESSION_ADDRESS, REVERSE)
{
    char buff[256] = {0};

    SESSION_ADDRESS_IPV4_TCP(sess1_addr);
    SESSION_ADDRESS_IPV6_UDP(sess2_addr);
    SESSION_ADDRESS_IPV4_UDP_IPV6_TCP(sess3_addr);

    session_address_reverse(&sess1_addr);
    session_address_reverse(&sess2_addr);
    session_address_reverse(&sess3_addr);

    session_address_tostring(&sess1_addr, buff, sizeof(buff));
    EXPECT_STREQ(buff, "192.168.1.3-192.168.1.2/5678-1234/");
    session_address_tostring(&sess2_addr, buff, sizeof(buff));
    EXPECT_STREQ(buff, "2001:db8::ff00:42:832a-2001:db8::ff00:42:8329/443-2345/");
    session_address_tostring(&sess3_addr, buff, sizeof(buff));
    EXPECT_STREQ(buff, "192.168.1.3-192.168.1.2/5678-1234/2001:db8::ff00:42:832a-2001:db8::ff00:42:8329/443-2345/");
}

TEST(SESSION_ADDRESS, SELFCMP)
{
    SESSION_ADDRESS_IPV4_TCP(sess1_addr);
    SESSION_ADDRESS_IPV6_UDP(sess2_addr);
    SESSION_ADDRESS_IPV4_UDP_IPV6_TCP(sess3_addr);

    EXPECT_TRUE(session_address_selfcmp(&sess1_addr) < 0);
    EXPECT_TRUE(session_address_selfcmp(&sess2_addr) < 0);
    EXPECT_TRUE(session_address_selfcmp(&sess3_addr) < 0);

    session_address_reverse(&sess1_addr);
    session_address_reverse(&sess2_addr);
    session_address_reverse(&sess3_addr);

    EXPECT_TRUE(session_address_selfcmp(&sess1_addr) > 0);
    EXPECT_TRUE(session_address_selfcmp(&sess2_addr) > 0);
    EXPECT_TRUE(session_address_selfcmp(&sess3_addr) > 0);
}

int main(int argc, char **argv)
{
    ::testing::InitGoogleTest(&argc, argv);
    return RUN_ALL_TESTS();
}
