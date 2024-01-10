add_executable(stellar stellar.cpp)

target_include_directories(stellar PUBLIC ${CMAKE_SOURCE_DIR}/src/packet)
target_include_directories(stellar PUBLIC ${CMAKE_SOURCE_DIR}/src/session)
target_include_directories(stellar PUBLIC ${CMAKE_SOURCE_DIR}/src/dupkt)
target_link_libraries(stellar session_manager dupkt_filter pthread)

install(TARGETS stellar RUNTIME DESTINATION bin COMPONENT Program)