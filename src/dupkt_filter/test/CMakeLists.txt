###############################################################################
# gtest
###############################################################################

add_executable(gtest_dupkt_filter gtest_dupkt_filter.cpp)
target_link_libraries(gtest_dupkt_filter dupkt_filter gtest)

include(GoogleTest)
gtest_discover_tests(gtest_dupkt_filter)