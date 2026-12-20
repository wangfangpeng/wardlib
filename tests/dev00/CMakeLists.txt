# No public library names, product headers, or installation rules in this tree.
add_library(dev00_pic OBJECT private.c)
add_library(dev00_archive STATIC $<TARGET_OBJECTS:dev00_pic>)
add_library(dev00_bridge SHARED export.c)
target_link_libraries(dev00_bridge PRIVATE dev00_archive)
foreach(target IN ITEMS dev00_pic dev00_archive dev00_bridge)
    ward_apply_flags(${target})
endforeach()

function(dev00_client target standard revision)
    add_executable(${target} main.c)
    set_property(TARGET ${target} PROPERTY C_STANDARD ${standard})
    ward_apply_flags(${target})
    target_link_libraries(${target} PRIVATE dev00_bridge)
    target_include_directories(${target} PRIVATE ../harness)
    target_compile_definitions(${target} PRIVATE EXPECTED_STANDARD=${revision}
        EXPECT_FORTIFY=$<NOT:$<CONFIG:Debug>>)
endfunction()

dev00_client(dev00_c99 99 199901L)
dev00_client(dev00_c11 11 201112L)
if(WARD_BUILD_ROLE STREQUAL "TARGET")
    return()
endif()

foreach(client IN ITEMS dev00_c99 dev00_c11)
    add_test(NAME ${client} COMMAND ${client})
    set_tests_properties(${client} PROPERTIES ENVIRONMENT
        "LLVM_PROFILE_FILE=${CMAKE_CURRENT_BINARY_DIR}/${client}-%m.profraw")
endforeach()

function(expect_command name result expected)
    add_test(NAME ${name} COMMAND "${CMAKE_COMMAND}" "-DRESULT=${result}" "-DEXPECTED=${expected}"
        -P "${CMAKE_CURRENT_SOURCE_DIR}/expect.cmake" -- ${ARGN})
endfunction()

function(expect_failure name expected)
    expect_command(${name} failure "${expected}" ${ARGN})
endfunction()

if(WARD_ENABLE_ASAN OR WARD_ENABLE_UBSAN)
    add_executable(dev00_detector detector.c)
    target_compile_definitions(dev00_detector PRIVATE TEST_${ward_detector})
    ward_apply_flags(dev00_detector)
    if(WARD_ENABLE_ASAN)
        expect_failure(asan.detect "AddressSanitizer: heap-buffer-overflow" $<TARGET_FILE:dev00_detector>)
    else()
        expect_failure(ubsan.detect "runtime error: signed integer overflow" $<TARGET_FILE:dev00_detector>)
    endif()
    string(TOLOWER "${ward_detector}" mode)
    set_tests_properties(${mode}.detect PROPERTIES ENVIRONMENT
        "${ward_detector}_OPTIONS=abort_on_error=0:exitcode=86:symbolize=0")
endif()

# Keep recursive builds, deliberate compiler errors and configure tests out of detector runs.
if(ward_detector)
    return()
endif()
include(guards.cmake)
