#include "gtest_utils.h"

#if 1
TEST(IP_REASSEMBLE, NESTED)
{
    // TODO
    // IP in IP, both with fragmentation
}
#endif

int main(int argc, char **argv)
{
    ::testing::InitGoogleTest(&argc, argv);
    return RUN_ALL_TESTS();
}
