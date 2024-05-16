add_executable(gtest_times gtest_times.cpp)
target_link_libraries(gtest_times times gtest)

include(GoogleTest)
gtest_discover_tests(gtest_times)