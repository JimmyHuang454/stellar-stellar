add_library(times times.cpp)
target_include_directories(times PUBLIC ${CMAKE_CURRENT_LIST_DIR})
target_include_directories(times PUBLIC ${CMAKE_SOURCE_DIR}/src/stellar)
target_link_libraries(times)

add_subdirectory(test)