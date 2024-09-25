add_executable(gtest_polling_manager
  gtest_polling_manager_main.cpp
)


include_directories(${CMAKE_SOURCE_DIR}/infra/module_manager/)

target_link_libraries(
  gtest_polling_manager
  polling_manager
  dl
  "-rdynamic"
  gtest
  gmock
)

include(GoogleTest)
gtest_discover_tests(gtest_polling_manager)