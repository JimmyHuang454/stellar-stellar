###############################################################################
# dupkt_filter
###############################################################################

add_library(dupkt_filter dupkt_filter.cpp)
target_include_directories(dupkt_filter PUBLIC ${CMAKE_CURRENT_LIST_DIR})
target_link_libraries(dupkt_filter packet timestamp dablooms)

add_subdirectory(test)