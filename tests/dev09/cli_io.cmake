function(check_fault name expected diagnostic)
    execute_process(COMMAND "${CMAKE_COMMAND}" -E env "WARD_TEST_FAULT=${name}" "${CLI}"
        INPUT_FILE "${CMAKE_CURRENT_LIST_DIR}/input.txt" RESULT_VARIABLE status
        OUTPUT_VARIABLE out ERROR_VARIABLE err)
    if(NOT "${status}" STREQUAL "2" OR NOT "${out}" STREQUAL "${expected}" OR
       NOT "${err}" STREQUAL "${diagnostic}")
        message(FATAL_ERROR "Unexpected CLI handling of ${name}")
    endif()
endfunction()

foreach(mode IN ITEMS lookup init create add close)
    check_fault("${mode}" "" "ward-check: cannot initialize\n")
endforeach()
check_fault(check "1: IO\n2: IO\n" "")
check_fault(wipe "1: OK\n" "")
check_fault(destroy "1: OK\n2: Below minimum length\n" "")
