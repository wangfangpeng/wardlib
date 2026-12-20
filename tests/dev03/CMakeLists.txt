find_package(Threads REQUIRED)
function(engine_test group name)
    add_executable(${group}_${name} ${name}.c)
    ward_apply_flags(${group}_${name})
    target_include_directories(${group}_${name} PRIVATE ../harness
        "${PROJECT_SOURCE_DIR}/src/common" "${PROJECT_SOURCE_DIR}/src/wardlib")
    set(library dev03_engine)
    if(ARGC GREATER 2)
        set(library "${ARGV2}")
    endif()
    target_link_libraries(${group}_${name} PRIVATE ${library} Threads::Threads)
    add_test(NAME ${group}.${name} COMMAND ${group}_${name})
    set_tests_properties(${group}.${name} PROPERTIES LABELS ${group} TIMEOUT 30
        ENVIRONMENT "LLVM_PROFILE_FILE=${CMAKE_CURRENT_BINARY_DIR}/${name}-%m.profraw")
endfunction()

function(engine_reject group)
    string(TOUPPER "${group}" flag)
    foreach(mode IN ITEMS TARGET NO_TESTS)
        if(mode STREQUAL "TARGET")
            set(conflict -DWARD_BUILD_ROLE=TARGET)
        else()
            set(conflict -DBUILD_TESTING=OFF)
        endif()
        add_test(NAME ${group}.reject_${mode} COMMAND "${CMAKE_COMMAND}" -DRESULT=failure
            "-DEXPECTED=WARD_${flag}_PREVIEW requires HOST and BUILD_TESTING=ON"
            -P "${PROJECT_SOURCE_DIR}/tests/dev00/expect.cmake" --
            "${CMAKE_COMMAND}" -S "${PROJECT_SOURCE_DIR}" -B "${CMAKE_CURRENT_BINARY_DIR}/deny-${mode}"
            -G "${CMAKE_GENERATOR}" -DWARD_${flag}_PREVIEW=ON ${conflict})
        set_tests_properties(${group}.reject_${mode} PROPERTIES LABELS ${group} TIMEOUT 30)
    endforeach()
endfunction()
engine_reject(dev03)
engine_test(dev03 config)
engine_test(dev03 snapshots)
engine_test(dev03 parallel)
if(APPLE)
    target_compile_definitions(dev03_config PRIVATE _DARWIN_C_SOURCE)
endif()
