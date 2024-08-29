add_library(dablooms dablooms.c murmur.c)
target_include_directories(dablooms PUBLIC ${CMAKE_CURRENT_LIST_DIR})
target_link_libraries(dablooms m)

add_subdirectory(test)