###############################################################################
# gtest
###############################################################################

add_executable(gtest_dablooms gtest_dablooms.cpp)
target_include_directories(gtest_dablooms PUBLIC ${CMAKE_CURRENT_LIST_DIR})
target_link_libraries(gtest_dablooms dablooms gtest)

include(GoogleTest)
gtest_discover_tests(gtest_dablooms)