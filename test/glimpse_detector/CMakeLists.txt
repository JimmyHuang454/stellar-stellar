add_executable(gtest_glimpse_detector gtest_glimpse_detector_main.cpp)

target_include_directories(gtest_glimpse_detector PRIVATE ${CMAKE_SOURCE_DIR}/deps/)
target_include_directories(gtest_glimpse_detector PRIVATE ${CMAKE_SOURCE_DIR}/decoders/glimpse_detector)

target_link_libraries(
gtest_glimpse_detector PRIVATE stellar_devel glimpse_detector cjson-static 
dl "-rdynamic"
gtest gmock
)

target_link_libraries(gtest_glimpse_detector PRIVATE -Wl,--whole-archive glimpse_detector -Wl,--no-whole-archive)

add_test(NAME gtest_glimpse_detector
         COMMAND gtest_glimpse_detector ${CMAKE_SOURCE_DIR}/test/glimpse_detector)