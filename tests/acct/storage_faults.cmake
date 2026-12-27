# Redirect a private test object only. Normal storage, journal and the common
# libraries all retain their native functions.
add_library(acct_storage_injected OBJECT "${model}/storage.c")
target_include_directories(acct_storage_injected PRIVATE "${model}" "${PROJECT_SOURCE_DIR}/src/common")
target_compile_options(acct_storage_injected PRIVATE -include "${CMAKE_CURRENT_SOURCE_DIR}/storage_fault.h")
target_compile_definitions(acct_storage_injected PRIVATE ACCT_STORAGE_REDIRECT)
ward_apply_flags(acct_storage_injected)

add_executable(acct_storage_faults storage_faults.c $<TARGET_OBJECTS:acct_storage_injected>)
target_include_directories(acct_storage_faults PRIVATE "${model}" ../harness "${PROJECT_SOURCE_DIR}/src/common")
target_link_libraries(acct_storage_faults PRIVATE dev02_common dev01_common Threads::Threads)
ward_apply_flags(acct_storage_faults)
if(APPLE)
    target_compile_definitions(acct_storage_injected PRIVATE _DARWIN_C_SOURCE)
    target_compile_definitions(acct_storage_faults PRIVATE _DARWIN_C_SOURCE)
endif()
add_test(NAME acct.storage_faults COMMAND acct_storage_faults)
set_tests_properties(acct.storage_faults PROPERTIES LABELS acct SKIP_RETURN_CODE 77 TIMEOUT 30
    ENVIRONMENT "LLVM_PROFILE_FILE=${CMAKE_CURRENT_BINARY_DIR}/storage-faults-%m.profraw")
foreach(file IN ITEMS storage_fault.h storage_faults.c)
    add_test(NAME acct.source_acct_${file} COMMAND "${CMAKE_COMMAND}"
        "-DINPUT=${CMAKE_CURRENT_SOURCE_DIR}/${file}" -P "${PROJECT_SOURCE_DIR}/cmake/check_source.cmake")
    set_tests_properties(acct.source_acct_${file} PROPERTIES LABELS acct TIMEOUT 10)
endforeach()
