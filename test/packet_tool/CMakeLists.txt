add_executable(packet_tool packet_tool.c)
target_link_libraries(packet_tool packet_manager pcap)

file(COPY split_pcap.sh DESTINATION ${CMAKE_CURRENT_BINARY_DIR})
file(COPY cmp_layers.sh DESTINATION ${CMAKE_CURRENT_BINARY_DIR})