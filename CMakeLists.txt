cmake_minimum_required(VERSION 3.14)
project(stack-unwind LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_library(stack_unwind INTERFACE)
target_include_directories(stack_unwind INTERFACE
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:include>
)

if(CMAKE_PROJECT_NAME STREQUAL PROJECT_NAME)
    add_executable(unwind_demo example/main.cpp)
    target_link_libraries(unwind_demo PRIVATE stack_unwind)
endif()
