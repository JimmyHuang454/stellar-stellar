add_executable(stellar stellar.cpp)
target_link_libraries(stellar id_generator session_manager pthread config packet_io)

install(TARGETS stellar RUNTIME DESTINATION bin COMPONENT Program)