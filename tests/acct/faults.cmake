# The forced include is private to a second copy of journal.c. Both the
# ordinary journal test and the linked common libraries use real I/O.
add_library(acct_journal_injected OBJECT "${model}/journal.c")
target_include_directories(acct_journal_injected PRIVATE "${model}" "${PROJECT_SOURCE_DIR}/src/common")
target_compile_options(acct_journal_injected PRIVATE -include "${CMAKE_CURRENT_SOURCE_DIR}/journal_fault.h")
target_compile_definitions(acct_journal_injected PRIVATE ACCT_JOURNAL_REDIRECT)
ward_apply_flags(acct_journal_injected)

add_executable(acct_journal_faults journal.c "${model}/transaction.c" "${model}/storage.c"
    $<TARGET_OBJECTS:acct_journal_injected>)
target_include_directories(acct_journal_faults PRIVATE "${model}" ../harness "${PROJECT_SOURCE_DIR}/src/common")
target_compile_definitions(acct_journal_faults PRIVATE ACCT_JOURNAL_FAULTS)
target_link_libraries(acct_journal_faults PRIVATE dev02_common dev01_common Threads::Threads)
ward_apply_flags(acct_journal_faults)
if(APPLE)
    target_compile_definitions(acct_journal_injected PRIVATE _DARWIN_C_SOURCE)
    target_compile_definitions(acct_journal_faults PRIVATE _DARWIN_C_SOURCE)
endif()
add_test(NAME acct.journal_faults COMMAND acct_journal_faults)
set_tests_properties(acct.journal_faults PROPERTIES LABELS acct SKIP_RETURN_CODE 77 TIMEOUT 90
    ENVIRONMENT "LLVM_PROFILE_FILE=${CMAKE_CURRENT_BINARY_DIR}/journal-faults-%m.profraw")
add_test(NAME acct.source_acct_journal_fault.h COMMAND "${CMAKE_COMMAND}"
    "-DINPUT=${CMAKE_CURRENT_SOURCE_DIR}/journal_fault.h" -P "${PROJECT_SOURCE_DIR}/cmake/check_source.cmake")
set_tests_properties(acct.source_acct_journal_fault.h PROPERTIES LABELS acct TIMEOUT 10)
