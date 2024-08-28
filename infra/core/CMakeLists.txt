set(SOURCE stellar_config.cpp stellar_stat.cpp stellar_core.cpp)
set(LIBRARY session_manager plugin_manager ip_reassembly packet_io snowflake packet pthread fieldstat4 toml nmx_pool)

set(PLUGIN http glimpse_detector)

add_library(core STATIC ${SOURCE})
target_link_libraries(core PUBLIC ${LIBRARY})

add_library(stellar_devel SHARED ${SOURCE})
set_target_properties(stellar_devel PROPERTIES LINK_FLAGS "-Wl,--version-script=${CMAKE_CURRENT_LIST_DIR}/version.map")
target_link_libraries(stellar_devel PRIVATE -Wl,--whole-archive ${LIBRARY} -Wl,--no-whole-archive)
target_include_directories(stellar_devel PUBLIC ${CMAKE_SOURCE_DIR}/src/utils)

