project(lab4
        LANGUAGES CXX)

set(CLI_DIR ${CMAKE_CURRENT_SOURCE_DIR}/cli)
set(INCLUDE_DIR ${CMAKE_CURRENT_SOURCE_DIR}/include)
set(SOURCE_DIR ${CMAKE_CURRENT_SOURCE_DIR}/src)
set(TESTS_DIR ${CMAKE_CURRENT_SOURCE_DIR}/tests)

add_task(4 1
        CLI_SOURCES task1.cpp
        LIB_SOURCES primitive_root.cpp
        TEST_SOURCES task1_test.cpp
)

target_include_directories(lab4_task1_lib
        PRIVATE
        ${CMAKE_SOURCE_DIR}/lab2/include
)

target_link_libraries(lab4_task1_lib
        PRIVATE
        lab2_task1_lib
)

target_include_directories(lab4_task1
        PRIVATE
        ${CMAKE_SOURCE_DIR}/lab2/include
)

target_link_libraries(lab4_task1
        PRIVATE
        lab2_task1_lib
)

target_include_directories(lab4_task1_test
        PRIVATE
        ${CMAKE_SOURCE_DIR}/lab2/include
)

target_link_libraries(lab4_task1_test
        PRIVATE
        lab2_task1_lib
)

add_task(4 2
        CLI_SOURCES task2.cpp
        LIB_SOURCES diffie_hellman.cpp key_derivation.cpp primitive_root.cpp
        TEST_SOURCES task2_test.cpp
)

target_include_directories(lab4_task2_lib
        PRIVATE
        ${CMAKE_SOURCE_DIR}/lab2/include
)

target_link_libraries(lab4_task2_lib
        PRIVATE
        lab2_task1_lib
        lab2_task2_lib
)

target_include_directories(lab4_task2
        PRIVATE
        ${CMAKE_SOURCE_DIR}/lab2/include
)

target_link_libraries(lab4_task2
        PRIVATE
        lab2_task1_lib
        lab2_task2_lib
)

target_include_directories(lab4_task2_test
        PRIVATE
        ${CMAKE_SOURCE_DIR}/lab2/include
)

target_link_libraries(lab4_task2_test
        PRIVATE
        lab2_task1_lib
        lab2_task2_lib
)
