# Standalone, opt-in HOST harness. The production readers never receive test hooks.
if(NOT CMAKE_C_COMPILER_ID MATCHES "Clang" OR NOT WARD_ENABLE_ASAN OR NOT ENABLE_PWQUALITY_COMPAT)
    message(FATAL_ERROR "WARD_DEV09_FUZZ requires Clang with libFuzzer, ASAN and pwquality")
endif()
include(CheckCSourceCompiles)
include(CMakePushCheckState)
cmake_push_check_state(RESET)
set(CMAKE_REQUIRED_FLAGS "-fsanitize=fuzzer,address")
check_c_source_compiles("
    #include <stddef.h>
    int LLVMFuzzerTestOneInput(const unsigned char *p, size_t n) {
        (void)p; (void)n; return 0;
    }" WARD_HAS_LIBFUZZER)
cmake_pop_check_state()
if(NOT WARD_HAS_LIBFUZZER)
    message(FATAL_ERROR "This compiler cannot link libFuzzer with AddressSanitizer")
endif()
foreach(lib IN ITEMS dev01_common dev02_common dev03_engine)
    target_compile_options(${lib} PRIVATE -fsanitize=fuzzer-no-link)
endforeach()
set(native "${PROJECT_SOURCE_DIR}/src/wardlib/config.c")
set_source_files_properties("${native}" "${adapter}/read.c" PROPERTIES COMPILE_DEFINITIONS
    "ward_fs_read_file=memory_read;compat_parent=memory_parent;compat_directory=no_fragments;close=memory_close")
closeout_test(dev09_fuzz dev03_engine inputs.c "${native}" "${adapter}/read.c"
    "${adapter}/settings.c" "${adapter}/diagnostic.c")
target_compile_definitions(dev09_fuzz PRIVATE ward_config_read=memory_config)
target_compile_options(dev09_fuzz PRIVATE -fsanitize=fuzzer-no-link)
target_link_options(dev09_fuzz PRIVATE -fsanitize=fuzzer)
add_dependencies(dev09_fuzz dev08_fixture)
