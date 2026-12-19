cmake_minimum_required(VERSION 3.20)

if(CMAKE_SOURCE_DIR STREQUAL CMAKE_BINARY_DIR)
    message(FATAL_ERROR "Use an out-of-source build: cmake -S . -B build/host")
endif()

include(cmake/options.cmake)
project(wardlib LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

include(cmake/compiler_flags.cmake)
include(cmake/platform_probes.cmake)

message(STATUS "DEV-00 ROLE=${WARD_BUILD_ROLE} A1-A4=UNSIGNED TARGET=UNVERIFIED")
message(STATUS "Configuration only: ${ward_profile} CLI_PROFILE=${CLI_PROFILE}")
message(STATUS "No product or install targets. Probes only.")

if(BUILD_TESTING)
    if(WARD_BUILD_ROLE STREQUAL "HOST")
        enable_testing()
    else()
        message(STATUS "TARGET probes are compile/link only. No CTest execution.")
    endif()
    add_subdirectory(tests/dev00)
endif()
