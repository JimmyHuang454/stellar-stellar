###############################################################################
# gtest
###############################################################################

add_executable(gtest_tuple gtest_tuple.cpp)
target_include_directories(gtest_tuple PUBLIC ${CMAKE_CURRENT_LIST_DIR})
target_link_libraries(gtest_tuple tuple gtest)

include(GoogleTest)
gtest_discover_tests(gtest_tuple)