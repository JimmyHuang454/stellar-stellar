###############################################################################
# gtest
###############################################################################

add_executable(gtest_eviction_filter gtest_eviction_filter.cpp)
target_link_libraries(gtest_eviction_filter eviction_filter gtest)

include(GoogleTest)
gtest_discover_tests(gtest_eviction_filter)