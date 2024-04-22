add_library(timestamp timestamp.cpp)
target_include_directories(timestamp PUBLIC ${CMAKE_CURRENT_LIST_DIR})
target_include_directories(timestamp PUBLIC ${CMAKE_SOURCE_DIR}/src/stellar)
target_link_libraries(timestamp)

add_subdirectory(test)