add_executable(stellar stellar.cpp stat.cpp cron.cpp)
target_link_libraries(stellar timestamp session_manager plugin_manager pthread config packet_io fieldstat4)

install(TARGETS stellar RUNTIME DESTINATION bin COMPONENT Program)