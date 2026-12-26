# Offline contract model only. No library, account files, helpers or install rules.
set(model "${PROJECT_SOURCE_DIR}/src/libacct")
function(acct_model_test name)
    add_executable(acct_${name} "${name}.c" "${model}/records.c" "${model}/verify.c" ${ARGN})
    target_include_directories(acct_${name} PRIVATE "${model}" ../harness)
    ward_apply_flags(acct_${name})
    add_test(NAME acct.${name} COMMAND acct_${name})
    set_tests_properties(acct.${name} PROPERTIES LABELS acct TIMEOUT 15
        ENVIRONMENT "LLVM_PROFILE_FILE=${CMAKE_CURRENT_BINARY_DIR}/${name}-%m.profraw")
endfunction()
acct_model_test(records)
acct_model_test(identity "${model}/identity.c")

foreach(mode IN ITEMS TARGET NO_TESTS)
    if(mode STREQUAL "TARGET")
        set(conflict -DWARD_BUILD_ROLE=TARGET)
    else()
        set(conflict -DBUILD_TESTING=OFF)
    endif()
    add_test(NAME acct.reject_${mode} COMMAND "${CMAKE_COMMAND}" -DRESULT=failure
        "-DEXPECTED=WARD_ACCT_MODEL requires HOST and BUILD_TESTING=ON"
        -P "${PROJECT_SOURCE_DIR}/tests/dev00/expect.cmake" --
        "${CMAKE_COMMAND}" -S "${PROJECT_SOURCE_DIR}" -B "${CMAKE_CURRENT_BINARY_DIR}/deny-${mode}"
        -G "${CMAKE_GENERATOR}" -DWARD_ACCT_MODEL=ON ${conflict})
    set_tests_properties(acct.reject_${mode} PROPERTIES LABELS acct TIMEOUT 30)
endforeach()

foreach(source IN ITEMS "${model}/records.h" "${model}/records.c" "${model}/verify.c"
                        "${model}/identity.c" "${model}/identity.h"
                        "${CMAKE_CURRENT_SOURCE_DIR}/records.c"
                        "${CMAKE_CURRENT_SOURCE_DIR}/identity.c")
    get_filename_component(name "${source}" NAME)
    get_filename_component(parent "${source}" DIRECTORY)
    get_filename_component(dir "${parent}" NAME)
    add_test(NAME acct.source_${dir}_${name} COMMAND "${CMAKE_COMMAND}"
        "-DINPUT=${source}" -P "${PROJECT_SOURCE_DIR}/cmake/check_source.cmake")
    set_tests_properties(acct.source_${dir}_${name} PROPERTIES LABELS acct TIMEOUT 10)
endforeach()

find_package(Python3 3.9 REQUIRED COMPONENTS Interpreter)
foreach(name IN ITEMS catalog recovery)
    add_test(NAME acct.${name} COMMAND "${Python3_EXECUTABLE}" -B
        "${CMAKE_CURRENT_SOURCE_DIR}/${name}.py")
    set_tests_properties(acct.${name} PROPERTIES LABELS acct TIMEOUT 20)
endforeach()
