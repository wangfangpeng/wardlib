# Injection is confined to this object. The guard, common library and
# fixture administration retain native file and directory operations.
add_library(acct_stage_injected OBJECT "${model}/home_stage.c")
target_include_directories(acct_stage_injected PRIVATE "${model}" "${PROJECT_SOURCE_DIR}/src/common")
target_compile_options(acct_stage_injected PRIVATE -include "${CMAKE_CURRENT_SOURCE_DIR}/home_stage_fault.h")
target_compile_definitions(acct_stage_injected PRIVATE ACCT_STAGE_REDIRECT)
ward_apply_flags(acct_stage_injected)

add_executable(acct_home_stage_faults home_stage_faults.c "${model}/storage.c"
    $<TARGET_OBJECTS:acct_stage_injected>)
target_include_directories(acct_home_stage_faults PRIVATE "${model}" ../harness "${PROJECT_SOURCE_DIR}/src/common")
target_link_libraries(acct_home_stage_faults PRIVATE dev02_common dev01_common Threads::Threads)
ward_apply_flags(acct_home_stage_faults)
if(APPLE)
    target_compile_definitions(acct_stage_injected PRIVATE _DARWIN_C_SOURCE)
    target_compile_definitions(acct_home_stage_faults PRIVATE _DARWIN_C_SOURCE)
endif()
add_test(NAME acct.home_stage_faults COMMAND acct_home_stage_faults)
set_tests_properties(acct.home_stage_faults PROPERTIES LABELS acct SKIP_RETURN_CODE 77 TIMEOUT 60
    ENVIRONMENT "LLVM_PROFILE_FILE=${CMAKE_CURRENT_BINARY_DIR}/home-stage-faults-%m.profraw")
foreach(file IN ITEMS home_stage_fault.h home_stage_faults.c)
    add_test(NAME acct.source_acct_${file} COMMAND "${CMAKE_COMMAND}"
        "-DINPUT=${CMAKE_CURRENT_SOURCE_DIR}/${file}" -P "${PROJECT_SOURCE_DIR}/cmake/check_source.cmake")
    set_tests_properties(acct.source_acct_${file} PROPERTIES LABELS acct TIMEOUT 10)
endforeach()
