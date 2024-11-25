if (CMAKE_CXX_CPPCHECK)
    list(APPEND CMAKE_CXX_CPPCHECK 
		"--suppress=*:${CMAKE_CURRENT_SOURCE_DIR}/*"
    )
	set(CMAKE_C_CPPCHECK ${CMAKE_CXX_CPPCHECK})
endif()

add_library(yyjson yyjson.c)