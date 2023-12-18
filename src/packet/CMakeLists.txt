###############################################################################
# packet
###############################################################################

add_library(packet packet.cpp packet_helpers.cpp)
target_include_directories(packet PUBLIC ${CMAKE_SOURCE_DIR}/src/packet)
target_include_directories(packet PUBLIC ${CMAKE_SOURCE_DIR}/src/tuple)
target_include_directories(packet PUBLIC ${CMAKE_SOURCE_DIR}/deps/uthash)
target_link_libraries(packet tuple)

###############################################################################
# gtest
###############################################################################

add_executable(gtest_packet gtest_packet.cpp)
target_include_directories(gtest_packet PUBLIC ${CMAKE_CURRENT_LIST_DIR})
target_link_libraries(gtest_packet packet gtest)

add_executable(gtest_packet_helpers gtest_packet_helpers.cpp)
target_include_directories(gtest_packet_helpers PUBLIC ${CMAKE_CURRENT_LIST_DIR})
target_link_libraries(gtest_packet_helpers packet gtest)

include(GoogleTest)
gtest_discover_tests(gtest_packet)
gtest_discover_tests(gtest_packet_helpers)