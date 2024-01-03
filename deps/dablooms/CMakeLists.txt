###############################################################################
# dablooms
###############################################################################

add_library(dablooms dablooms.cpp murmur.cpp)
target_include_directories(dablooms PUBLIC ${CMAKE_CURRENT_LIST_DIR})
target_link_libraries(dablooms)

add_subdirectory(test)