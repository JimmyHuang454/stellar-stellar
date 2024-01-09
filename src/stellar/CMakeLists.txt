add_executable(stellar stellar.cpp)

target_include_directories(stellar PUBLIC ${CMAKE_SOURCE_DIR}/src/packet)
target_include_directories(stellar PUBLIC ${CMAKE_SOURCE_DIR}/src/session)
target_include_directories(stellar PUBLIC ${CMAKE_SOURCE_DIR}/src/timestamp)
target_link_libraries(stellar session_manager pthread)

install(TARGETS stellar RUNTIME DESTINATION bin COMPONENT Program)