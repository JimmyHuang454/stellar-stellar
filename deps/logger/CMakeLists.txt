add_library(logger log.c)
target_include_directories(logger PUBLIC ${CMAKE_CURRENT_LIST_DIR})
target_include_directories(logger PUBLIC ${CMAKE_SOURCE_DIR}/include)

target_link_libraries(logger toml)

add_subdirectory(test)