# Only the duplicate objects in this directory see injected failures.
set(adapter "${PROJECT_SOURCE_DIR}/src/wardlib/compat")
set(fixture "${PROJECT_BINARY_DIR}/src/wardlib/compat/fixtures/baseline.wdict")
function(closeout_test name dependency)
    add_executable(${name} ${ARGN})
    ward_apply_flags(${name})
    target_include_directories(${name} PRIVATE "${PROJECT_SOURCE_DIR}/tests/harness"
        "${PROJECT_SOURCE_DIR}/src/common" "${PROJECT_SOURCE_DIR}/src/wardlib"
        "${adapter}" "${adapter}/include")
    target_link_libraries(${name} PRIVATE ${dependency})
    if(APPLE)
        target_compile_definitions(${name} PRIVATE _DARWIN_C_SOURCE)
    endif()
endfunction()

if(ENABLE_PWQUALITY_COMPAT)
    set_source_files_properties("${adapter}/paths.c" "${adapter}/read.c" PROPERTIES
        COMPILE_DEFINITIONS "close=test_close;ward_fs_read_file=test_read;ward_fs_list_conf_suffix=test_list;ward_free_zero=test_free")
    set_property(SOURCE "${adapter}/read.c" APPEND PROPERTY COMPILE_DEFINITIONS free=test_release)
    closeout_test(dev09_io dev03_engine config_io.c "${adapter}/paths.c" "${adapter}/read.c"
        "${adapter}/settings.c" "${adapter}/diagnostic.c")
    file(MAKE_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/config.work")
    add_test(NAME dev09.config_io COMMAND dev09_io)
    set_tests_properties(dev09.config_io PROPERTIES LABELS dev09 TIMEOUT 30
        WORKING_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/config.work"
        ENVIRONMENT "LC_ALL=C;LLVM_PROFILE_FILE=${CMAKE_CURRENT_BINARY_DIR}/config-%m.profraw")
endif()

if(ENABLE_CRACKLIB_COMPAT AND ENABLE_PWQUALITY_COMPAT)
    set(cli "${PROJECT_SOURCE_DIR}/src/tools/ward-check.c")
    set_source_files_properties("${cli}" PROPERTIES COMPILE_DEFINITIONS
        "ward_ctx_create=test_create;ward_ctx_destroy=test_destroy;ward_ctx_add_dict=test_add;ward_check=test_check;ward_memzero=test_wipe;ward_policy_init_default=test_init;compat_lookup=test_lookup;close=test_close_cli")
    closeout_test(dev09_cli dev03_engine "${cli}" cli_io.c "${adapter}/identity.c" "${adapter}/paths.c")
    target_compile_definitions(dev09_cli PRIVATE WARD_COMPAT_DICTIONARY="${fixture}")
    add_dependencies(dev09_cli dev08_fixture)
    add_test(NAME dev09.cli_io COMMAND "${CMAKE_COMMAND}" "-DCLI=$<TARGET_FILE:dev09_cli>"
        -P "${CMAKE_CURRENT_SOURCE_DIR}/cli_io.cmake")
    set_tests_properties(dev09.cli_io PROPERTIES LABELS dev09 TIMEOUT 30
        ENVIRONMENT "LC_ALL=C;LLVM_PROFILE_FILE=${CMAKE_CURRENT_BINARY_DIR}/cli-%m.profraw")
endif()

find_package(Python3 3.9 QUIET COMPONENTS Interpreter)
if(Python3_Interpreter_FOUND)
    add_test(NAME dev09.streams COMMAND "${Python3_EXECUTABLE}"
        "${CMAKE_CURRENT_SOURCE_DIR}/streams.py" "$<TARGET_FILE:dev08_cli>" "${ENABLE_CRACKLIB_COMPAT}")
    set_tests_properties(dev09.streams PROPERTIES LABELS dev09 TIMEOUT 60
        ENVIRONMENT "LC_ALL=C;LLVM_PROFILE_FILE=${CMAKE_CURRENT_BINARY_DIR}/streams-%m.profraw")
endif()

if(WARD_DEV09_FUZZ)
    add_subdirectory(fuzz)
endif()

set(tools "${PROJECT_SOURCE_DIR}/src/tools")
set(dict "${PROJECT_SOURCE_DIR}/src/wardlib/dictionary.c")
set_source_files_properties("${dict}" PROPERTIES COMPILE_DEFINITIONS
    "calloc=resource_calloc;close=resource_close;mmap=resource_map;ward_fs_read_opened=resource_read;ward_free_zero=resource_wipe")
set_source_files_properties("${tools}/pack.c" PROPERTIES COMPILE_DEFINITIONS ward_store_le=checked_store)
closeout_test(dev09_resources dev03_engine resources.c "${tools}/pack.c" "${dict}")
target_include_directories(dev09_resources PRIVATE "${tools}")
file(MAKE_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/resources.work")
add_test(NAME dev09.resources COMMAND dev09_resources)
set_tests_properties(dev09.resources PROPERTIES LABELS dev09 TIMEOUT 30
    WORKING_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/resources.work"
    ENVIRONMENT "LLVM_PROFILE_FILE=${CMAKE_CURRENT_BINARY_DIR}/resources-%m.profraw")

set_source_files_properties("${tools}/ward-pack.c" PROPERTIES COMPILE_DEFINITIONS
    "close=pack_close;ward_free_zero=pack_free;ward_fs_atomic_write=pack_publish")
closeout_test(dev09_publish dev05_pack publish.c "${tools}/ward-pack.c")
add_test(NAME dev09.publish COMMAND "${CMAKE_COMMAND}" "-DCLI=$<TARGET_FILE:dev09_publish>"
    -P "${CMAKE_CURRENT_SOURCE_DIR}/publish.cmake")
set_tests_properties(dev09.publish PROPERTIES LABELS dev09 TIMEOUT 30
    ENVIRONMENT "LLVM_PROFILE_FILE=${CMAKE_CURRENT_BINARY_DIR}/publish-%m.profraw")
