engine_reject(dev08)
function(adapter_test test adapter)
    foreach(kind IN ITEMS STATIC SHARED)
        if(TARGET dev08_${adapter}_${kind})
            set(name dev08_test_${test}_${kind})
            add_executable(${name} ${test}.c)
            ward_apply_flags(${name})
            target_include_directories(${name} PRIVATE ../harness)
            target_link_libraries(${name} PRIVATE dev08_${adapter}_${kind})
            if(APPLE)
                target_compile_definitions(${name} PRIVATE _DARWIN_C_SOURCE)
            endif()
            file(MAKE_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/${name}.work")
            add_test(NAME dev08.${test}.${kind} COMMAND ${name})
            set_tests_properties(dev08.${test}.${kind} PROPERTIES LABELS dev08 TIMEOUT 30
                WORKING_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/${name}.work"
                ENVIRONMENT "LC_ALL=C;LLVM_PROFILE_FILE=${CMAKE_CURRENT_BINARY_DIR}/${name}-%m.profraw")
        endif()
    endforeach()
endfunction()
adapter_test(settings quality)
adapter_test(quality quality)
adapter_test(facade crack)
if(ENABLE_CRACKLIB_COMPAT)
    add_executable(dev08_identity identity.c ../../src/wardlib/compat/identity.c)
    ward_apply_flags(dev08_identity)
    target_compile_definitions(dev08_identity PRIVATE getpwuid_r=fake_uid)
    target_include_directories(dev08_identity PRIVATE ../harness ../../src/wardlib ../../src/common ../../src/wardlib/compat)
    target_link_libraries(dev08_identity PRIVATE dev01_common)
    add_test(NAME dev08.identity COMMAND dev08_identity)
    set_tests_properties(dev08.identity PROPERTIES LABELS dev08 TIMEOUT 30)
endif()
add_test(NAME dev08.cli COMMAND "${CMAKE_COMMAND}" "-DCLI=$<TARGET_FILE:dev08_cli>"
    "-DFIXTURE=${PROJECT_BINARY_DIR}/src/wardlib/compat/fixtures/baseline.wdict"
    "-DWITH_CRACK=${ENABLE_CRACKLIB_COMPAT}" -P "${CMAKE_CURRENT_SOURCE_DIR}/cli.cmake")
set_tests_properties(dev08.cli PROPERTIES LABELS dev08 TIMEOUT 30
    ENVIRONMENT "LC_ALL=C;LLVM_PROFILE_FILE=${CMAKE_CURRENT_BINARY_DIR}/cli-%m.profraw")

if(ENABLE_CRACKLIB_COMPAT AND ENABLE_PWQUALITY_COMPAT)
    set(adapter "${PROJECT_SOURCE_DIR}/src/wardlib/compat")
    add_library(dev08_injected OBJECT
        "${adapter}/identity.c" "${adapter}/crack.c" "${adapter}/legacy.c"
        "${adapter}/settings.c" "${adapter}/read.c" "${adapter}/diagnostic.c"
        "${adapter}/paths.c" "${adapter}/quality.c" "${adapter}/rating.c" "${adapter}/random.c")
    target_compile_definitions(dev08_injected PRIVATE
        getpwuid_r=simulated_uid getpwnam_r=simulated_name
        ward_memzero=simulated_wipe ward_rand_bytes=simulated_random
        ward_dictionary_find=simulated_find malloc=simulated_malloc strdup=simulated_copy
        WARD_Q_CONFIG="empty/absent" WARD_COMPAT_DICTIONARY="${PROJECT_BINARY_DIR}/src/wardlib/compat/fixtures/baseline.wdict")
    if(APPLE)
        target_compile_definitions(dev08_injected PRIVATE _DARWIN_C_SOURCE)
    endif()
    add_executable(dev08_faults faults.c $<TARGET_OBJECTS:dev08_injected>)
    foreach(target IN ITEMS dev08_faults dev08_injected)
        ward_apply_flags(${target})
        target_include_directories(${target} PRIVATE ../harness ../../src/wardlib ../../src/common
            "${adapter}" "${adapter}/include")
    endforeach()
    target_link_libraries(dev08_faults PRIVATE dev03_engine)
    add_dependencies(dev08_faults dev08_fixture)
    add_test(NAME dev08.faults COMMAND dev08_faults)
    set_tests_properties(dev08.faults PROPERTIES LABELS dev08 TIMEOUT 30
        ENVIRONMENT "LLVM_PROFILE_FILE=${CMAKE_CURRENT_BINARY_DIR}/faults-%m.profraw")
endif()

add_test(NAME dev08.metadata COMMAND "${CMAKE_COMMAND}"
    "-DWITH_QUALITY=${ENABLE_PWQUALITY_COMPAT}" -P "${PROJECT_SOURCE_DIR}/tests/dev09/metadata.cmake")
set_tests_properties(dev08.metadata PROPERTIES LABELS dev08)
