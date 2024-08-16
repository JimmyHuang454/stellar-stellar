add_library(tuple tuple.cpp)
target_include_directories(tuple PUBLIC ${CMAKE_CURRENT_LIST_DIR})
target_include_directories(tuple PUBLIC ${CMAKE_SOURCE_DIR}/deps/crc32)
target_include_directories(tuple PUBLIC ${CMAKE_SOURCE_DIR}/include)
target_link_libraries(tuple)

add_subdirectory(test)