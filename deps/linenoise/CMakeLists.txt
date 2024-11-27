add_library(linenoise STATIC linenoise.c)
target_include_directories(linenoise PUBLIC ${CMAKE_CURRENT_LIST_DIR})

target_compile_options(linenoise PRIVATE -Wno-error=type-limits)