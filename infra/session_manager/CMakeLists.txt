add_library(session_manager
    session_utils.c
    session_pool.c
    session_table.c
    session_timer.c
    session_dabloom.c
    session_transition.c
    session_monitor.c
    session_debugger.c
    session_manager.c
    session_manager_cfg.c
    session_manager_rte.c
    session_manager_stat.c
)
target_include_directories(session_manager PUBLIC ${CMAKE_CURRENT_LIST_DIR})
target_include_directories(session_manager PUBLIC ${CMAKE_SOURCE_DIR}/infra/)
target_include_directories(session_manager PUBLIC ${CMAKE_SOURCE_DIR}/include)
target_link_libraries(session_manager timeout packet_manager tcp_reassembly exdata fieldstat4 monitor)

add_subdirectory(test)