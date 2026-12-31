function(reject_build target diagnostic)
    set_property(TARGET ${target} PROPERTY EXCLUDE_FROM_ALL TRUE)
    expect_failure(${target} "${diagnostic}" "${CMAKE_COMMAND}"
        --build "${CMAKE_BINARY_DIR}" --target ${target})
    set_tests_properties(${target} PROPERTIES RUN_SERIAL TRUE)
endfunction()

function(reject_compile kind diagnostic)
    add_library(deny_${kind} OBJECT deny.c)
    ward_apply_flags(deny_${kind})
    target_compile_definitions(deny_${kind} PRIVATE DENY_${kind})
    reject_build(deny_${kind} "${diagnostic}")
endfunction()
reject_compile(NARROW "(conversion from|loses integer precision|changes value)")
reject_compile(VLA "(variable length array|variable-length array)")
reject_compile(PROTOTYPE "no previous prototype")
reject_compile(STRLCPY "(undeclared|implicit declaration)[^\n]*strlcpy")
reject_compile(RANDOM "(undeclared|implicit declaration)[^\n]*arc4random")

dev00_client(deny_private_link 11 201112L)
target_compile_definitions(deny_private_link PRIVATE CHECK_HIDDEN)
reject_build(deny_private_link "(undefined reference[^\n]*probe_private|_probe_private[^\n]*referenced from)")

set(scan "${PROJECT_SOURCE_DIR}/cmake/check_source.cmake")
foreach(source IN ITEMS private.c export.c main.c probe.h ../harness/ward_test.h detector.c)
    get_filename_component(filename "${source}" NAME)
    add_test(NAME scan.${filename} COMMAND "${CMAKE_COMMAND}"
        "-DINPUT=${CMAKE_CURRENT_SOURCE_DIR}/${source}" -P "${scan}")
endforeach()
foreach(token IN ITEMS strcpy gets sprintf strtok)
    set(input "${CMAKE_CURRENT_BINARY_DIR}/banned-${token}.c")
    file(WRITE "${input}" "void example(void) { ${token}(); }\n")
    expect_failure(deny_${token} "Banned identifier ${token}" "${CMAKE_COMMAND}"
        "-DINPUT=${input}" -P "${scan}")
endforeach()

add_test(NAME no_products COMMAND "${CMAKE_COMMAND}"
    "-DBUILD=${CMAKE_BINARY_DIR}" "-DROOT=${PROJECT_SOURCE_DIR}"
    "-DPREVIEW=${WARD_ACCT_PREVIEW}" "-DSTATIC=${WARD_BUILD_STATIC}"
    "-DSHARED=${WARD_BUILD_SHARED}" "-DSUFFIX=${CMAKE_SHARED_LIBRARY_SUFFIX}"
    -P "${CMAKE_CURRENT_SOURCE_DIR}/inspect.cmake")
set_tests_properties(no_products PROPERTIES RUN_SERIAL TRUE)

set(matrix "${CMAKE_CURRENT_BINARY_DIR}/matrix")
set(configure_base "${CMAKE_COMMAND}" -S "${PROJECT_SOURCE_DIR}" -G "${CMAKE_GENERATOR}"
    -DBUILD_TESTING=OFF)
set(configure ${configure_base} "-DCMAKE_C_COMPILER=${CMAKE_C_COMPILER}")
function(reject_config name diagnostic)
    expect_failure(config.${name} "${diagnostic}" ${configure} -B "${matrix}/${name}" ${ARGN})
endfunction()

file(MAKE_DIRECTORY "${matrix}/in-source")
configure_file("${PROJECT_SOURCE_DIR}/CMakeLists.txt" "${matrix}/in-source/CMakeLists.txt" COPYONLY)
expect_failure(config.in-source "out-of-source" "${CMAKE_COMMAND}"
    -S "${matrix}/in-source" -B "${matrix}/in-source")

reject_config(profile "Invalid CLI_PROFILE" -DCLI_PROFILE=minimal)
reject_config(case "Invalid CLI_PROFILE" -DCLI_PROFILE=CORE)
reject_config(empty "Invalid CLI_PROFILE" -DCLI_PROFILE=)
reject_config(boolean "Invalid ENABLE_IPMI_CRED" -DENABLE_IPMI_CRED=typo)
reject_config(role "Invalid WARD_BUILD_ROLE" -DWARD_BUILD_ROLE=BOTH)
reject_config(account-no-tests "WARD_ACCT_PREVIEW requires HOST" -DWARD_ACCT_PREVIEW=ON)
reject_config(account-ipmi "account preview supports" -DBUILD_TESTING=ON
              -DWARD_ACCT_PREVIEW=ON -DENABLE_IPMI_CRED=ON)
reject_config(account-full "account preview supports" -DBUILD_TESTING=ON
              -DWARD_ACCT_PREVIEW=ON -DCLI_PROFILE=full)
reject_config(product "excludes product" -DWARD_BUILD_PRODUCT=ON)
reject_config(install "excludes product" -DWARD_ENABLE_INSTALL=ON)
reject_config(static CON-05 -DWARD_BUILD_SHARED=OFF)
reject_config(neither "at least one library" -DWARD_BUILD_SHARED=OFF -DWARD_BUILD_STATIC=OFF)
reject_config(fortify "conflicts with Debug" -DCMAKE_BUILD_TYPE=Debug -DWARD_REQUIRE_FORTIFY=ON)
reject_config(noopt "conflicts with Debug or -O0" -DCMAKE_C_FLAGS=-O0 -DWARD_REQUIRE_FORTIFY=ON)
reject_config(sanitizers "separate builds" -DWARD_ENABLE_ASAN=ON -DWARD_ENABLE_TSAN=ON)
reject_config(analyzer "Unavailable clang-tidy" -DBUILD_TESTING=ON -DWARD_ENABLE_STATIC_ANALYSIS=ON
              "-DWARD_STATIC_ANALYZER=${matrix}/missing-tidy")
set(toolchain "-DCMAKE_TOOLCHAIN_FILE=${PROJECT_SOURCE_DIR}/cmake/toolchains/linux.cmake")
expect_failure(config.target "TARGET requires" ${configure_base}
    -B "${matrix}/target" -DWARD_BUILD_ROLE=TARGET)
reject_config(host "HOST cannot use" "${toolchain}")
expect_failure(config.compiler "Missing cross compiler WARD_CC" ${configure_base}
    -B "${matrix}/compiler" -DWARD_BUILD_ROLE=TARGET "${toolchain}")
set_tests_properties(config.compiler PROPERTIES ENVIRONMENT
    "WARD_CC=${matrix}/no-such-cc;WARD_CPU=aarch64;WARD_SYSROOT=${matrix}")

foreach(crack IN ITEMS ON OFF)
    foreach(pw IN ITEMS ON OFF)
        set(name "profile.${crack}.${pw}")
        if(crack AND pw)
            set(expected STANDARD_PROFILE)
        else()
            set(expected "TRIMMED_PROFILE [(]CMP-04 required[)]")
        endif()
        expect_command(${name} success "${expected} CLI_PROFILE=core" ${configure}
            -B "${matrix}/${name}" -DENABLE_CRACKLIB_COMPAT=${crack} -DENABLE_PWQUALITY_COMPAT=${pw})
    endforeach()
endforeach()
