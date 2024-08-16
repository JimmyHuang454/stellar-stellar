add_definitions(-fPIC)
include_directories(${CMAKE_BINARY_DIR}/vendor/llhttp/include)
include_directories(${CMAKE_BINARY_DIR}/vendor/brotli/include)
include_directories(${CMAKE_SOURCE_DIR}/deps)

set(HTTP_SRC http_decoder.cpp http_decoder_utils.cpp http_decoder_half.cpp
             http_decoder_table.cpp http_decoder_string.cpp http_content_decompress.cpp
             http_decoder_result_queue.cpp http_decoder_stat.cpp http_decoder_tunnel.cpp)

add_library(http STATIC ${HTTP_SRC})
add_library(http_dyn SHARED ${HTTP_SRC})
set_target_properties(http PROPERTIES LINK_FLAGS "-Wl,--version-script=${CMAKE_CURRENT_SOURCE_DIR}/version.map")
target_include_directories(http PUBLIC ${CMAKE_SOURCE_DIR}/deps/)
target_link_libraries(http z llhttp-static fieldstat4 brotli-dec-static brotli-common-static nmx_pool toml)
set_target_properties(http PROPERTIES PREFIX "") 

set_target_properties(http_dyn PROPERTIES PREFIX "") 
target_link_libraries(http_dyn z llhttp-static fieldstat4 brotli-dec-static brotli-common-static nmx_pool toml)