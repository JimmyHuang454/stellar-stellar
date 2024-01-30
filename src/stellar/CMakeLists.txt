add_executable(stellar stellar.cpp)
target_link_libraries(stellar session_manager pthread config mrzcpd)

install(TARGETS stellar RUNTIME DESTINATION bin COMPONENT Program)