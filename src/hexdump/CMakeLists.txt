add_library(hexdump hexdump.cpp)
target_include_directories(hexdump PUBLIC ${CMAKE_CURRENT_LIST_DIR})
target_link_libraries(hexdump)