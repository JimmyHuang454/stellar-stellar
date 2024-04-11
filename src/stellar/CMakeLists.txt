add_executable(stellar stellar.cpp)
target_link_libraries(stellar timestamp session_manager plugin_manager pthread config packet_io)

install(TARGETS stellar RUNTIME DESTINATION bin COMPONENT Program)