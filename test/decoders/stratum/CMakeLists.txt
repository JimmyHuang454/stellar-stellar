set(DECODER_NAME stratum)

add_library(${DECODER_NAME}_test SHARED stratum_test_plugin.cpp)
add_dependencies(${DECODER_NAME}_test ${DECODER_NAME})
set_target_properties(${DECODER_NAME}_test PROPERTIES PREFIX "")

set(TEST_RUN_DIR ${CMAKE_BINARY_DIR}/testing)

include_directories(${CMAKE_SOURCE_DIR}/include)
include_directories(${CMAKE_SOURCE_DIR}/src)
include_directories(${CMAKE_SOURCE_DIR}/deps/toml)
include_directories(${CMAKE_BINARY_DIR}/vendors/cjson/src/cjson/include)
include_directories(${PROJECT_SOURCE_DIR}/decoders/stratum)
include_directories(${PROJECT_SOURCE_DIR}/include/stellar)

add_executable(gtest_pcap_stratum stratum_decoder_pcap_gtest.cpp dummy.c ${PROJECT_SOURCE_DIR}/decoders/stratum/stratum_decoder.cpp)
target_link_libraries(gtest_pcap_stratum gtest pcap cjson-static logger)

add_executable(stratum_test_main plugin_test_main.cpp)
set_target_properties(stratum_test_main 
    PROPERTIES 
    LINK_OPTIONS 
    "-rdynamic" 
    )
set_target_properties(stratum_test_main 
    PROPERTIES 
    LINK_FLAGS  
    "-rdynamic" 
    )
set(LINK_FLAGS "-rdynamic")
#target_link_options(stratum_test_main PRIVATE -Wl,--whole-archive logger -Wl,--no-whole-archive)
set(CMAKE_VERBOSE_MAKEFILE ON)
target_link_libraries(stratum_test_main gtest cjson-static logger stellar_lib)

add_subdirectory(test_based_on_stellar)

#copy pcap file folder to build directory
file(COPY ${CMAKE_CURRENT_SOURCE_DIR}/pcap DESTINATION ${CMAKE_BINARY_DIR}/test/decoders/stratum)

include(GoogleTest)
gtest_discover_tests(gtest_pcap_stratum)
