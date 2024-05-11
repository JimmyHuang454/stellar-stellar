#include <gtest/gtest.h>

#include "inject_priv.h"

/******************************************************************************
 * BUILD_UDP_PACKET
 ******************************************************************************/

// IPv4
TEST(BUILD_IPV4_BASED_UDP_PACKET, NO_PAYLOD)
{
    // TODO
}

TEST(BUILD_IPV4_BASED_UDP_PACKET, WITH_PAYLOD)
{
    // TODO
}

// IPv6
TEST(BUILD_IPV6_BASED_UDP_PACKET, NO_PAYLOD)
{
    // TODO
}

TEST(BUILD_IPV6_BASED_UDP_PACKET, WITH_PAYLOD)
{
    // TODO
}

// IPv4 + IPv6
TEST(BUILD_IPV4_IPV6_BASED_UDP_PACKET, WITH_PAYLOD)
{
    // TODO
}

// IPv6 + IPv4
TEST(BUILD_IPV6_IPV4_BASED_UDP_PACKET, WITH_PAYLOD)
{
    // TODO
}

// GRE
TEST(BUILD_GRE_BASED_UDP_PACKET, WITH_PAYLOD)
{
    // TODO
}

int main(int argc, char **argv)
{
    ::testing::InitGoogleTest(&argc, argv);
    return RUN_ALL_TESTS();
}
