add_library(timeout STATIC timeout.c timeout-bitops.c)
target_include_directories(timeout PUBLIC ${CMAKE_CURRENT_LIST_DIR})