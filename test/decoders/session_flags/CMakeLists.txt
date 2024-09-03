set(DECODER_NAME session_flags)

add_library(${DECODER_NAME}_test SHARED session_flags_test_plugin.cpp)
add_dependencies(${DECODER_NAME}_test ${DECODER_NAME})
set_target_properties(${DECODER_NAME}_test PROPERTIES PREFIX "")

set(TEST_RUN_DIR ${CMAKE_BINARY_DIR}/testing)

include_directories(${CMAKE_SOURCE_DIR}/include)
include_directories(${CMAKE_SOURCE_DIR}/src)
include_directories(${CMAKE_BINARY_DIR}/vendors/cjson/src/cjson/include)
include_directories(${PROJECT_SOURCE_DIR}/decoders/session_flags)
include_directories(${PROJECT_SOURCE_DIR}/include/stellar)

add_executable(gtest_session_flags_pcap session_flags_pcap_test.cpp 
                                        dummy.c 
                                        ${PROJECT_SOURCE_DIR}/decoders/session_flags/fet.cpp 
                                        ${PROJECT_SOURCE_DIR}/decoders/session_flags/onlinemean.c 
                                        ${PROJECT_SOURCE_DIR}/decoders/session_flags/session_flags_plugin.cpp
                                        ${PROJECT_SOURCE_DIR}/decoders/session_flags/session_flags.cpp 
                                        ${PROJECT_SOURCE_DIR}/decoders/session_flags/tunneling.cpp)
target_link_libraries(gtest_session_flags_pcap gtest pcap hyperscan_static hyperscan_runtime_static logger cjson-static libmesa_sts)

add_executable(gtest_session_flags_static session_flags_static_test.cpp 
                                        dummy.c 
                                        ${PROJECT_SOURCE_DIR}/decoders/session_flags/fet.cpp 
                                        ${PROJECT_SOURCE_DIR}/decoders/session_flags/onlinemean.c 
                                        ${PROJECT_SOURCE_DIR}/decoders/session_flags/session_flags_plugin.cpp
                                        ${PROJECT_SOURCE_DIR}/decoders/session_flags/session_flags.cpp 
                                        ${PROJECT_SOURCE_DIR}/decoders/session_flags/tunneling.cpp)
target_link_libraries(gtest_session_flags_static gtest pcap hyperscan_static hyperscan_runtime_static logger cjson-static libmesa_sts)

add_executable(session_flags_test_main plugin_test_main.cpp)
set_target_properties(session_flags_test_main 
    PROPERTIES 
    LINK_OPTIONS 
    "-rdynamic" 
    )
set_target_properties(session_flags_test_main 
    PROPERTIES 
    LINK_FLAGS  
    "-rdynamic" 
    )
set(LINK_FLAGS "-rdynamic")

target_link_libraries(session_flags_test_main PUBLIC gtest cjson-static stellar_lib -Wl,--whole-archive packet_parser -Wl,--no-whole-archive)

add_subdirectory(test_based_on_stellar)

#copy pcap file folder to build directory
file(COPY ${CMAKE_CURRENT_SOURCE_DIR}/pcap DESTINATION ${CMAKE_BINARY_DIR}/test/decoders/session_flags)
file(COPY ${CMAKE_CURRENT_SOURCE_DIR}/test_based_on_stellar/env/session_flags.toml DESTINATION ${CMAKE_BINARY_DIR}/test/decoders/session_flags/etc/session_flags/)

include(GoogleTest)
gtest_discover_tests(gtest_session_flags_pcap)
gtest_discover_tests(gtest_session_flags_static)
