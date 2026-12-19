if(CMAKE_CONFIGURATION_TYPES OR NOT CMAKE_C_COMPILER_ID MATCHES "^(AppleClang|Clang|GNU)$")
    message(FATAL_ERROR "DEV-00 requires a single-config generator and Clang or GCC")
endif()
if(WARD_BUILD_ROLE STREQUAL "HOST" AND CMAKE_CROSSCOMPILING)
    message(FATAL_ERROR "HOST cannot cross compile")
endif()

# Link a real executable even when a toolchain normally probes with static libraries.
include(CheckCSourceCompiles)
function(ward_check_toolchain)
    set(CMAKE_TRY_COMPILE_TARGET_TYPE EXECUTABLE)
    string(JOIN " " CMAKE_REQUIRED_FLAGS ${ward_compile} -fPIE)
    set(CMAKE_REQUIRED_LINK_OPTIONS ${ward_link} ${ward_exe_link})
    set(conditions "")
    if(WARD_BUILD_ROLE STREQUAL "TARGET")
        if(NOT IS_DIRECTORY "${CMAKE_SYSROOT}" OR CMAKE_SYSROOT STREQUAL "/")
            message(FATAL_ERROR "TARGET requires an explicit SDK sysroot")
        endif()
        if(CMAKE_SYSTEM_PROCESSOR MATCHES "^(arm|armv[5-8].*)$")
            set(cpu "__arm__")
        elseif(CMAKE_SYSTEM_PROCESSOR MATCHES "^(arm64|aarch64)$")
            set(cpu "__aarch64__")
        elseif(CMAKE_SYSTEM_PROCESSOR MATCHES "^riscv(32|64)$")
            set(cpu "__riscv")
            string(APPEND conditions "
                #if !defined(__riscv_xlen) || __riscv_xlen != ${CMAKE_MATCH_1}
                #error Wrong RISC-V XLEN
                #endif")
        elseif(CMAKE_SYSTEM_PROCESSOR STREQUAL "x86_64")
            set(cpu "__x86_64__")
        else()
            message(FATAL_ERROR "Unrecognized target CPU: ${CMAKE_SYSTEM_PROCESSOR}")
        endif()
        string(APPEND conditions "
            #if !defined(__linux__) || !defined(__ELF__) || !defined(${cpu})
            #error Wrong target platform
            #endif")
    endif()
    if(NOT CMAKE_BUILD_TYPE STREQUAL "Debug")
        string(APPEND conditions "
            #if !defined(__OPTIMIZE__) || _FORTIFY_SOURCE != 2
            #error Expected optimized fortification
            #endif")
    endif()
    unset(WARD_LINK_OK CACHE)
    check_c_source_compiles("${conditions}
        #include <stdio.h>
        #if !defined(__SSP_STRONG__) && !defined(__SSP_ALL__)
        #error Missing strong stack protector
        #endif
        int main(void) {
            char line[32];
            return fgets(line, sizeof(line), stdin) == NULL;
        }"
        WARD_LINK_OK
        FAIL_REGEX "unsupported option|unrecognized option|argument unused|ignored option"
        FAIL_REGEX "warning:.*ignored")
    if(NOT WARD_LINK_OK)
        message(FATAL_ERROR "Cannot compile/link ${WARD_BUILD_ROLE} probe (detector=${ward_detector})")
    endif()
endfunction()
ward_check_toolchain()
