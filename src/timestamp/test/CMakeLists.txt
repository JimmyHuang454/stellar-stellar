###############################################################################
# gtest
###############################################################################

add_executable(gtest_timestamp gtest_timestamp.cpp)
target_link_libraries(gtest_timestamp timestamp gtest)

include(GoogleTest)
gtest_discover_tests(gtest_timestamp)