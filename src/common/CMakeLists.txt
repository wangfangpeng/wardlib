# Candidate implementation for host tests. No install rules or public include paths.
set(common_sources error.c memory.c bounds.c)
add_library(dev01_common STATIC ${common_sources})
ward_apply_flags(dev01_common)
target_include_directories(dev01_common PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")

# Check an actual call with the same strict flags used by the archive.
include(CheckCSourceCompiles)
set(CMAKE_TRY_COMPILE_TARGET_TYPE EXECUTABLE)
string(JOIN " " CMAKE_REQUIRED_FLAGS ${ward_compile})
set(CMAKE_REQUIRED_LINK_OPTIONS ${ward_link} ${ward_exe_link})
set(CMAKE_REQUIRED_DEFINITIONS -D_DEFAULT_SOURCE)
unset(WARD_HAS_EXPLICIT_BZERO CACHE)
check_c_source_compiles("
    #include <string.h>
    int main(void) {
        char bytes[16];
        explicit_bzero(bytes, sizeof(bytes));
        return 0;
    }" WARD_HAS_EXPLICIT_BZERO)
if(WARD_HAS_EXPLICIT_BZERO)
    set_source_files_properties(memory.c PROPERTIES COMPILE_DEFINITIONS _DEFAULT_SOURCE)
    message(STATUS "DEV-01 wipe: explicit_bzero")
elseif(APPLE AND WARD_BUILD_ROLE STREQUAL "HOST")
    set(CMAKE_REQUIRED_DEFINITIONS -D__STDC_WANT_LIB_EXT1__=1)
    unset(WARD_HAS_MEMSET_S CACHE)
    check_c_source_compiles("
        #include <stdint.h>
        #include <string.h>
        int main(void) {
            char bytes[16];
            return sizeof(bytes) > RSIZE_MAX || memset_s(bytes, sizeof(bytes), 0, sizeof(bytes));
        }" WARD_HAS_MEMSET_S)
    if(NOT WARD_HAS_MEMSET_S)
        message(FATAL_ERROR "DEV-01 requires explicit_bzero or Apple HOST memset_s")
    endif()
    set_source_files_properties(memory.c PROPERTIES COMPILE_DEFINITIONS
        "__STDC_WANT_LIB_EXT1__=1;WARD_DEV01_APPLE_HOST=1")
    message(STATUS "DEV-01 wipe: Apple HOST memset_s, target explicit_bzero UNVERIFIED")
else()
    message(FATAL_ERROR "DEV-01 requires explicit_bzero")
endif()

foreach(file IN ITEMS ward_common.h ${common_sources})
    add_test(NAME dev01.source.${file} COMMAND "${CMAKE_COMMAND}"
        "-DINPUT=${CMAKE_CURRENT_SOURCE_DIR}/${file}" -P "${PROJECT_SOURCE_DIR}/cmake/check_source.cmake")
    set_tests_properties(dev01.source.${file} PROPERTIES LABELS dev01)
endforeach()

if(WARD_DEV02_PREVIEW)
    set(dev02_sources file.c names.c publish.c random.c entropy.c audit.c)
    add_library(dev02_common STATIC ${dev02_sources})
    ward_apply_flags(dev02_common)
    target_link_libraries(dev02_common PRIVATE dev01_common)
    if(APPLE)
        target_compile_definitions(dev02_common PRIVATE _DARWIN_C_SOURCE)
        message(STATUS "DEV-02 Apple HOST getentropy, Linux getrandom UNVERIFIED")
    endif()
    foreach(file IN ITEMS ward_io.h io_internal.h ${dev02_sources})
        add_test(NAME dev02.source.${file} COMMAND "${CMAKE_COMMAND}"
            "-DINPUT=${CMAKE_CURRENT_SOURCE_DIR}/${file}" -P "${PROJECT_SOURCE_DIR}/cmake/check_source.cmake")
        set_tests_properties(dev02.source.${file} PROPERTIES LABELS dev02)
    endforeach()
endif()
