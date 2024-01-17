###############################################################################
# eviction_filter
###############################################################################

add_library(eviction_filter eviction_filter.cpp)
target_include_directories(eviction_filter PUBLIC ${CMAKE_CURRENT_LIST_DIR})
target_link_libraries(eviction_filter packet timestamp dablooms)

add_subdirectory(test)