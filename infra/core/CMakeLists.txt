set(SOURCE stellar_config.c stellar_stat.c stellar_core.c)

add_library(core STATIC ${SOURCE})
target_link_libraries(core PUBLIC ${LIBRARY})

add_library(stellar_devel SHARED ${SOURCE})
set_target_properties(stellar_devel PROPERTIES LINK_FLAGS "-Wl,--version-script=${CMAKE_CURRENT_LIST_DIR}/version.map")
target_link_libraries(stellar_devel PRIVATE -Wl,--whole-archive ${LIBRARY} -Wl,--no-whole-archive)

