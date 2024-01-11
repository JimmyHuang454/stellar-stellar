add_executable(stellar stellar.cpp)
target_link_libraries(stellar session_manager)
target_link_libraries(stellar dupkt_filter)
target_link_libraries(stellar eviction_filter)
target_link_libraries(stellar pthread)

install(TARGETS stellar RUNTIME DESTINATION bin COMPONENT Program)