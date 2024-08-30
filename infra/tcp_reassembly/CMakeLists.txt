add_library(tcp_reassembly tcp_reassembly.c)
target_include_directories(tcp_reassembly PUBLIC ${CMAKE_CURRENT_LIST_DIR})
target_include_directories(tcp_reassembly PUBLIC ${CMAKE_SOURCE_DIR}/deps/list)
target_include_directories(tcp_reassembly PUBLIC ${CMAKE_SOURCE_DIR}/deps/logger)
target_include_directories(tcp_reassembly PUBLIC ${CMAKE_SOURCE_DIR}/include)
target_link_libraries(tcp_reassembly interval_tree logger)

add_subdirectory(test)