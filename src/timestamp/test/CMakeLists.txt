###############################################################################
# gtest
###############################################################################

add_executable(gtest_timestamp gtest_timestamp.cpp)
target_include_directories(gtest_timestamp PUBLIC ${CMAKE_CURRENT_LIST_DIR})
target_link_libraries(gtest_timestamp timestamp gtest)

include(GoogleTest)
gtest_discover_tests(gtest_timestamp)