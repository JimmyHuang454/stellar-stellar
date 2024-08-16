add_library(packet
    packet_parser.cpp
    packet_builder.cpp
    packet_filter.cpp
    packet_dump.cpp
    packet_utils.cpp
    packet_ldbc.cpp
    packet_layer.cpp
    packet_tunnel.cpp
    checksum.cpp)
target_include_directories(packet PUBLIC ${CMAKE_CURRENT_LIST_DIR})
target_include_directories(packet PUBLIC ${CMAKE_SOURCE_DIR}/deps/uthash)
target_include_directories(packet PUBLIC ${CMAKE_SOURCE_DIR}/include)
target_include_directories(packet PUBLIC ${CMAKE_SOURCE_DIR}/src/utils)
target_link_libraries(packet tuple log dablooms)

add_subdirectory(test)