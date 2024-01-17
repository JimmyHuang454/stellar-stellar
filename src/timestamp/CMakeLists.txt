###############################################################################
# timestamp
###############################################################################

add_library(timestamp timestamp.cpp)
target_include_directories(timestamp PUBLIC ${CMAKE_CURRENT_LIST_DIR})
target_link_libraries(timestamp)

add_subdirectory(test)