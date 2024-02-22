###############################################################################
# ip_reassemble
###############################################################################

add_library(ip_reassemble ip_reassemble.cpp)
target_include_directories(ip_reassemble PUBLIC ${CMAKE_CURRENT_LIST_DIR})
target_link_libraries(ip_reassemble timestamp packet)

add_subdirectory(test)