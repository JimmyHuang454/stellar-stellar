add_definitions(-fPIC)
include_directories(${CMAKE_SOURCE_DIR}/deps)
include_directories(${CMAKE_BINARY_DIR}/vendors/cjson/src/cjson/include)

set(STRATUM_SRC stratum_decoder.cpp)

add_library(stratum STATIC ${STRATUM_SRC})
add_library(stratum_dyn SHARED ${STRATUM_SRC})
set_target_properties(stratum PROPERTIES LINK_FLAGS "-Wl,--version-script=${CMAKE_CURRENT_SOURCE_DIR}/version.map")

set_target_properties(stratum PROPERTIES PREFIX "") 

target_link_libraries(stratum_dyn)
set_target_properties(stratum_dyn PROPERTIES PREFIX "") 