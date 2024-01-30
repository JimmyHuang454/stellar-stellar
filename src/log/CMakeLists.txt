###############################################################################
# log
###############################################################################

add_library(log log.cpp)
target_include_directories(log PUBLIC ${CMAKE_CURRENT_LIST_DIR})
target_link_libraries(log toml)

add_subdirectory(test)