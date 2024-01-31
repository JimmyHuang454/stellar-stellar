###############################################################################
# session manager
###############################################################################

add_library(session_manager
    session.cpp
    session_pool.cpp
    session_table.cpp
    session_timer.cpp
    session_queue.cpp
    session_manager.cpp
)
target_include_directories(session_manager PUBLIC ${CMAKE_CURRENT_LIST_DIR})
target_link_libraries(session_manager timeout dupkt_filter eviction_filter log id_generator)

add_subdirectory(test)