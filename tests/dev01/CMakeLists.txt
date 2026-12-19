find_package(Threads REQUIRED)

function(dev01_test name file)
    add_executable(dev01_${name} ${file} ${ARGN})
    ward_apply_flags(dev01_${name})
    target_include_directories(dev01_${name} PRIVATE ../harness "${PROJECT_SOURCE_DIR}/src/common")
    if(NOT ARGN)
        target_link_libraries(dev01_${name} PRIVATE dev01_common)
    endif()
    add_test(NAME dev01.${name} COMMAND dev01_${name})
    set_tests_properties(dev01.${name} PROPERTIES LABELS dev01 TIMEOUT 30
        ENVIRONMENT "LLVM_PROFILE_FILE=${CMAKE_CURRENT_BINARY_DIR}/${name}-%m.profraw")
endfunction()

dev01_test(errors errors.c)
dev01_test(wipe wipe.c)
dev01_test(compare compare.c)
dev01_test(bounds bounds.c)
dev01_test(endian endian.c)
dev01_test(threads threads.c)
target_link_libraries(dev01_threads PRIVATE Threads::Threads)
# Also consume the private header from a strict C99 client.
set_property(TARGET dev01_bounds PROPERTY C_STANDARD 99)

if(WARD_ENABLE_ASAN AND CMAKE_C_COMPILER_ID MATCHES "Clang")
    dev01_test(before_free before_free.c)
endif()

if(APPLE AND NOT WARD_HAS_EXPLICIT_BZERO)
    # Compile an isolated variant. Never override a symbol in the real archive.
    dev01_test(wipe_failure wipe_failure.c "${PROJECT_SOURCE_DIR}/src/common/memory.c")
    target_compile_definitions(dev01_wipe_failure PRIVATE
        __STDC_WANT_LIB_EXT1__=1 WARD_DEV01_APPLE_HOST=1 memset_s=dev01_reject_wipe)
endif()

foreach(mode IN ITEMS TARGET NO_TESTS)
    if(mode STREQUAL "TARGET")
        set(conflict -DWARD_BUILD_ROLE=TARGET)
    else()
        set(conflict -DBUILD_TESTING=OFF)
    endif()
    add_test(NAME dev01.reject_${mode} COMMAND "${CMAKE_COMMAND}" -DRESULT=failure
        "-DEXPECTED=WARD_DEV01_PREVIEW requires HOST and BUILD_TESTING=ON"
        -P "${PROJECT_SOURCE_DIR}/tests/dev00/expect.cmake" --
        "${CMAKE_COMMAND}" -S "${PROJECT_SOURCE_DIR}" -B "${CMAKE_CURRENT_BINARY_DIR}/deny-${mode}"
        -G "${CMAKE_GENERATOR}" -DWARD_DEV01_PREVIEW=ON ${conflict})
    set_tests_properties(dev01.reject_${mode} PROPERTIES LABELS dev01 TIMEOUT 30)
endforeach()
