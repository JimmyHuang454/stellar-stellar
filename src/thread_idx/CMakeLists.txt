add_library(thread_idx thread_idx.cpp)
target_include_directories(thread_idx PUBLIC ${CMAKE_CURRENT_LIST_DIR})
target_include_directories(thread_idx PUBLIC ${CMAKE_SOURCE_DIR}/include)
target_link_libraries(thread_idx)
