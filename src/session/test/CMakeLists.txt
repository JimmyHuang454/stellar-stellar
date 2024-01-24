###############################################################################
# gtest
###############################################################################

add_executable(gtest_session gtest_session.cpp)
target_link_libraries(gtest_session session_manager gtest)

add_executable(gtest_session_pool gtest_session_pool.cpp)
target_link_libraries(gtest_session_pool session_manager gtest)

add_executable(gtest_session_table gtest_session_table.cpp)
target_link_libraries(gtest_session_table session_manager gtest)

add_executable(gtest_session_timer gtest_session_timer.cpp)
target_link_libraries(gtest_session_timer session_manager gtest)

add_executable(gtest_session_queue gtest_session_queue.cpp)
target_link_libraries(gtest_session_queue session_manager gtest)

add_executable(gtest_tcp_init_to_opening gtest_tcp_init_to_opening.cpp)
target_link_libraries(gtest_tcp_init_to_opening session_manager gtest)

add_executable(gtest_tcp_opening_to_active gtest_tcp_opening_to_active.cpp)
target_link_libraries(gtest_tcp_opening_to_active session_manager gtest)

add_executable(gtest_tcp_active_to_closing gtest_tcp_active_to_closing.cpp)
target_link_libraries(gtest_tcp_active_to_closing session_manager gtest)

add_executable(gtest_tcp_opening_to_closing gtest_tcp_opening_to_closing.cpp)
target_link_libraries(gtest_tcp_opening_to_closing session_manager gtest)

add_executable(gtest_tcp_init_to_opening_to_active_to_closing_to_closed gtest_tcp_init_to_opening_to_active_to_closing_to_closed.cpp)
target_link_libraries(gtest_tcp_init_to_opening_to_active_to_closing_to_closed session_manager gtest)

add_executable(gtest_udp_init_to_opening_to_closing gtest_udp_init_to_opening_to_closing.cpp)
target_link_libraries(gtest_udp_init_to_opening_to_closing session_manager gtest)

add_executable(gtest_udp_init_to_opening_to_active_to_closing gtest_udp_init_to_opening_to_active_to_closing.cpp)
target_link_libraries(gtest_udp_init_to_opening_to_active_to_closing session_manager gtest)

include(GoogleTest)
gtest_discover_tests(gtest_session)
gtest_discover_tests(gtest_session_pool)
gtest_discover_tests(gtest_session_table)
gtest_discover_tests(gtest_session_timer)
gtest_discover_tests(gtest_session_queue)
gtest_discover_tests(gtest_tcp_init_to_opening)
gtest_discover_tests(gtest_tcp_opening_to_active)
gtest_discover_tests(gtest_tcp_active_to_closing)
gtest_discover_tests(gtest_tcp_opening_to_closing)
gtest_discover_tests(gtest_tcp_init_to_opening_to_active_to_closing_to_closed)
gtest_discover_tests(gtest_udp_init_to_opening_to_closing)
gtest_discover_tests(gtest_udp_init_to_opening_to_active_to_closing)