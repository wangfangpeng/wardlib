set(common_dir "${PROJECT_SOURCE_DIR}/src/common")
function(dev02_target target)
    ward_apply_flags(${target})
    target_include_directories(${target} PRIVATE ../harness "${common_dir}")
    if(APPLE)
        target_compile_definitions(${target} PRIVATE _DARWIN_C_SOURCE)
    endif()
endfunction()

function(dev02_test name lib)
    add_executable(dev02_${name} ${name}.c)
    dev02_target(dev02_${name})
    target_link_libraries(dev02_${name} PRIVATE ${lib})
    add_test(NAME dev02.${name} COMMAND dev02_${name})
    set_tests_properties(dev02.${name} PROPERTIES LABELS dev02 TIMEOUT 30
        ENVIRONMENT "LLVM_PROFILE_FILE=${CMAKE_CURRENT_BINARY_DIR}/${name}-%m.profraw")
endfunction()

dev02_test(files dev02_common)
dev02_test(events dev02_common)
find_package(Threads REQUIRED)
dev02_test(parallel dev02_common)
target_link_libraries(dev02_parallel PRIVATE Threads::Threads)

foreach(mode IN ITEMS TARGET NO_TESTS)
    if(mode STREQUAL "TARGET")
        set(conflict -DWARD_BUILD_ROLE=TARGET)
    else()
        set(conflict -DBUILD_TESTING=OFF)
    endif()
    add_test(NAME dev02.reject_${mode} COMMAND "${CMAKE_COMMAND}" -DRESULT=failure
        "-DEXPECTED=WARD_DEV02_PREVIEW requires HOST and BUILD_TESTING=ON"
        -P "${PROJECT_SOURCE_DIR}/tests/dev00/expect.cmake" --
        "${CMAKE_COMMAND}" -S "${PROJECT_SOURCE_DIR}" -B "${CMAKE_CURRENT_BINARY_DIR}/deny-${mode}"
        -G "${CMAKE_GENERATOR}" -DWARD_DEV02_PREVIEW=ON ${conflict})
    set_tests_properties(dev02.reject_${mode} PROPERTIES LABELS dev02 TIMEOUT 30)
endforeach()

# Compile an isolated copy. No redirect flags reach the normal archives.
add_library(dev02_injected STATIC
    "${common_dir}/file.c" "${common_dir}/names.c" "${common_dir}/publish.c" "${common_dir}/random.c")
dev02_target(dev02_injected)
target_compile_definitions(dev02_injected PRIVATE DEV02_REDIRECT ward_memzero=fault_wipe)
target_compile_options(dev02_injected PRIVATE -include "${CMAKE_CURRENT_SOURCE_DIR}/fault.h")
target_link_libraries(dev02_injected PRIVATE dev01_common)
dev02_test(faults dev02_injected)

dev02_test(provider dev01_common)
target_sources(dev02_provider PRIVATE "${common_dir}/random.c" "${common_dir}/entropy.c")
target_compile_definitions(dev02_provider PRIVATE getentropy=dev02_getentropy getrandom=dev02_getrandom)

add_test(NAME dev02.archive COMMAND "${CMAKE_COMMAND}"
    "-DCOMMANDS=${PROJECT_BINARY_DIR}/compile_commands.json"
    "-DARCHIVE=$<TARGET_FILE:dev02_common>" "-DPLATFORM=${CMAKE_SYSTEM_NAME}"
    "-DNM=${CMAKE_NM}" "-DREADELF=${CMAKE_READELF}"
    -P "${CMAKE_CURRENT_SOURCE_DIR}/archive.cmake")
set_tests_properties(dev02.archive PROPERTIES LABELS dev02 TIMEOUT 30)
