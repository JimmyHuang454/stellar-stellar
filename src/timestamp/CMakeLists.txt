###############################################################################
# timestamp
###############################################################################

add_library(timestamp timestamp.cpp)
target_include_directories(timestamp PUBLIC ${CMAKE_SOURCE_DIR}/src/timestamp)
target_link_libraries(timestamp)

add_subdirectory(test)