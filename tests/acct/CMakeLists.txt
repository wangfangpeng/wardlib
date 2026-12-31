# Offline contract model only. No library, account files, helpers or install rules.
set(model "${PROJECT_SOURCE_DIR}/src/libacct")
function(acct_model_test name)
    add_executable(acct_${name} "${name}.c" "${model}/records.c" "${model}/verify.c" ${ARGN})
    target_include_directories(acct_${name} PRIVATE "${model}" ../harness
        "${PROJECT_SOURCE_DIR}/src/common" "${PROJECT_SOURCE_DIR}/src/wardlib")
    ward_apply_flags(acct_${name})
    add_test(NAME acct.${name} COMMAND acct_${name})
    set_tests_properties(acct.${name} PROPERTIES LABELS acct TIMEOUT 15
        ENVIRONMENT "LLVM_PROFILE_FILE=${CMAKE_CURRENT_BINARY_DIR}/${name}-%m.profraw")
endfunction()
find_package(Threads REQUIRED)
set(common_memory "${PROJECT_SOURCE_DIR}/src/common/memory.c")
if(APPLE)
    set_source_files_properties("${common_memory}" PROPERTIES COMPILE_DEFINITIONS
        "__STDC_WANT_LIB_EXT1__=1;WARD_DEV01_APPLE_HOST=1")
else()
    set_source_files_properties("${common_memory}" PROPERTIES COMPILE_DEFINITIONS _DEFAULT_SOURCE)
endif()

# Compile the interface proposals only. Do not link them with private fixtures.
foreach(std IN ITEMS 99 11)
    add_library(acct_contract_c${std} OBJECT contract.c pre03_consumer.c)
    set_target_properties(acct_contract_c${std} PROPERTIES C_STANDARD ${std})
    target_include_directories(acct_contract_c${std} PRIVATE contract)
    ward_apply_flags(acct_contract_c${std})
    # Reject both inclusion orders for the intended diagnostic, not any failure.
    foreach(order IN ITEMS candidate_first private_first)
        if(order STREQUAL "candidate_first")
            set(first "ward/acct.h")
            set(second "domain.h")
            set(reason "Never include a candidate ABI and HOST fixture declarations together")
        else()
            set(first "domain.h")
            set(second "ward/acct.h")
            set(reason "Private domain fixtures and the candidate interface are distinct")
        endif()
        set(mixed "acct.pre03_reject_${order}_c${std}")
        add_test(NAME "${mixed}" COMMAND "${CMAKE_COMMAND}" -DRESULT=failure
            "-DEXPECTED=${reason}" -P "${PROJECT_SOURCE_DIR}/tests/dev00/expect.cmake" --
            "${CMAKE_C_COMPILER}" "-std=c${std}" -fsyntax-only -x c
            "-I${CMAKE_CURRENT_SOURCE_DIR}/contract" "-I${model}"
            -include "${first}" -include "${second}" "${CMAKE_CURRENT_SOURCE_DIR}/contract.c")
        set_tests_properties("${mixed}" PROPERTIES LABELS acct TIMEOUT 30)
    endforeach()
endforeach()
add_test(NAME acct.metadata COMMAND "${CMAKE_COMMAND}" -P "${CMAKE_CURRENT_SOURCE_DIR}/metadata.cmake")
set_tests_properties(acct.metadata PROPERTIES LABELS acct TIMEOUT 10)
add_executable(acct_platform platform.c)
ward_apply_flags(acct_platform)
target_link_libraries(acct_platform PRIVATE Threads::Threads ${CMAKE_DL_LIBS})

set(image_core "${model}/inventory.c" "${model}/identity.c" "${model}/image.c")
set(domain_core ${image_core} "${model}/sort.c" "${model}/domain.c" "${model}/transaction.c" "${model}/age_display.c")
set(dispatch_core ${domain_core} "${model}/user_defaults.c" "${model}/defaults.c" "${model}/usage.c" "${model}/command.c" "${model}/dispatch.c")
set(ledger_core "${model}/ledger.c" "${model}/executor.c" "${model}/failure.c")

acct_model_test(records)
acct_model_test(home_plan "${model}/home_plan.c" "${model}/command.c" "${model}/defaults.c"
    "${model}/user_defaults.c")
acct_model_test(usage "${model}/usage.c" "${model}/command.c")
foreach(name IN ITEMS option_policy option_policy_vectors)
    acct_model_test(${name} "${model}/option_policy.c" "${model}/command.c")
endforeach()
acct_model_test(user_defaults "${model}/defaults.c" "${model}/user_defaults.c")
foreach(name IN ITEMS identity inventory diagnose defaults failure transaction executor command age_display home)
    acct_model_test(${name} "${model}/${name}.c")
endforeach()
acct_model_test(policy "${model}/identity.c" "${model}/policy.c" "${PROJECT_SOURCE_DIR}/src/wardlib/utf8.c")
acct_model_test(image ${image_core} "${common_memory}")
acct_model_test(sort "${model}/sort.c" ${image_core} "${common_memory}")
acct_model_test(domain ${domain_core} "${common_memory}")
acct_model_test(pre03_binding ${domain_core} "${common_memory}")
target_link_libraries(acct_pre03_binding PRIVATE Threads::Threads)
acct_model_test(pre04_capacity ${domain_core} "${common_memory}")
target_link_libraries(acct_pre04_capacity PRIVATE Threads::Threads)
acct_model_test(ledger ${ledger_core})
# PRE-04 measures only the private domain's own allocation requests. All
# other targets (including the common allocator) keep the ordinary domain.
add_library(acct_domain_measured OBJECT "${model}/domain.c")
target_include_directories(acct_domain_measured PRIVATE "${model}" "${PROJECT_SOURCE_DIR}/src/common")
target_compile_options(acct_domain_measured PRIVATE -include "${CMAKE_CURRENT_SOURCE_DIR}/pre04_alloc.h")
target_compile_definitions(acct_domain_measured PRIVATE ACCT_PRE04_TRACE)
target_link_libraries(acct_domain_measured PRIVATE Threads::Threads)
ward_apply_flags(acct_domain_measured)
set(measured_core ${domain_core})
list(REMOVE_ITEM measured_core "${model}/domain.c")
acct_model_test(pre04_budget ${measured_core} "$<TARGET_OBJECTS:acct_domain_measured>" "${common_memory}")
target_link_libraries(acct_pre04_budget PRIVATE Threads::Threads)
acct_model_test(dispatch ${dispatch_core} "${common_memory}")
set(group_cli_core ${dispatch_core} "${model}/group_cli.c" "${model}/option_policy.c")
acct_model_test(groups ${group_cli_core} "${common_memory}")
acct_model_test(group_cli ${group_cli_core} "${common_memory}")
acct_model_test(failcmd ${dispatch_core} ${ledger_core} "${model}/failcmd.c" "${common_memory}")
acct_model_test(preflight ${domain_core} "${model}/diagnose.c" "${model}/preflight.c" "${common_memory}")
foreach(name IN ITEMS domain ledger dispatch groups group_cli failcmd preflight)
    target_link_libraries(acct_${name} PRIVATE Threads::Threads)
endforeach()

if(WARD_DEV02_PREVIEW)
    set(archive_support ${ledger_core} "${model}/archive_failcmd.c" "${model}/failcmd.c"
        "${model}/archive_ledger.c" "${model}/archive_book.c"
        "${model}/archive_seal.c" "${model}/home_stage.c"
        "${model}/archive_codec.c" "${model}/journal.c" "${model}/storage.c")
    set(archive_core "${model}/archive.c" ${archive_support})
    # Stop only the restart fixture after a real checkpoint. Do not redirect journal.c.
    add_library(acct_archive_injected OBJECT "${model}/archive.c")
    target_include_directories(acct_archive_injected PRIVATE "${model}" "${PROJECT_SOURCE_DIR}/src/common")
    target_compile_options(acct_archive_injected PRIVATE -include "${CMAKE_CURRENT_SOURCE_DIR}/archive_fault.h")
    target_compile_definitions(acct_archive_injected PRIVATE ACCT_ARCHIVE_REDIRECT)
    ward_apply_flags(acct_archive_injected)
    if(APPLE)
        target_compile_definitions(acct_archive_injected PRIVATE _DARWIN_C_SOURCE)
    endif()
    acct_model_test(archive_restart ${dispatch_core} ${archive_support} $<TARGET_OBJECTS:acct_archive_injected>)
    acct_model_test(archive ${domain_core} ${archive_core})
    acct_model_test(archive_ledger ${domain_core} ${archive_core})
    acct_model_test(archive_dispatch ${dispatch_core} ${archive_core})
    acct_model_test(archive_failcmd ${dispatch_core} ${archive_core})
    set(archive_home_core ${dispatch_core} ${archive_core} "${model}/archive_home.c" "${model}/archive_release.c" "${model}/archive_lifecycle.c"
        "${model}/home.c" "${model}/home_plan.c" "${model}/home_gate.c")
    list(APPEND archive_home_core "${model}/archive_peer.c")
    add_library(acct_cross_injected OBJECT "${model}/archive_cross.c")
    target_include_directories(acct_cross_injected PRIVATE "${model}" "${PROJECT_SOURCE_DIR}/src/common")
    target_compile_options(acct_cross_injected PRIVATE -include "${CMAKE_CURRENT_SOURCE_DIR}/archive_cross_fault.h")
    target_compile_definitions(acct_cross_injected PRIVATE ACCT_CROSS_REDIRECT)
    ward_apply_flags(acct_cross_injected)
    if(APPLE)
        target_compile_definitions(acct_cross_injected PRIVATE _DARWIN_C_SOURCE)
    endif()
    acct_model_test(archive_cross_restart ${archive_home_core} "${model}/archive_delivery.c" "${model}/archive_retire.c" "${model}/archive_compensate.c" $<TARGET_OBJECTS:acct_cross_injected>)
    list(APPEND archive_home_core "${model}/archive_cross.c")
    add_library(acct_delivery_injected OBJECT "${model}/archive_delivery.c")
    target_include_directories(acct_delivery_injected PRIVATE "${model}" "${PROJECT_SOURCE_DIR}/src/common")
    target_compile_options(acct_delivery_injected PRIVATE -include "${CMAKE_CURRENT_SOURCE_DIR}/archive_delivery_fault.h")
    target_compile_definitions(acct_delivery_injected PRIVATE ACCT_DELIVERY_REDIRECT)
    ward_apply_flags(acct_delivery_injected)
    if(APPLE)
        target_compile_definitions(acct_delivery_injected PRIVATE _DARWIN_C_SOURCE)
    endif()
    add_library(acct_retire_injected OBJECT "${model}/archive_retire.c")
    target_include_directories(acct_retire_injected PRIVATE "${model}" "${PROJECT_SOURCE_DIR}/src/common")
    target_compile_options(acct_retire_injected PRIVATE -include "${CMAKE_CURRENT_SOURCE_DIR}/archive_retire_fault.h")
    target_compile_definitions(acct_retire_injected PRIVATE ACCT_RETIRE_REDIRECT)
    ward_apply_flags(acct_retire_injected)
    if(APPLE)
        target_compile_definitions(acct_retire_injected PRIVATE _DARWIN_C_SOURCE)
    endif()
    acct_model_test(archive_retire_restart ${archive_home_core} "${model}/archive_delivery.c" $<TARGET_OBJECTS:acct_retire_injected>)
    list(APPEND archive_home_core "${model}/archive_retire.c")
    add_library(acct_compensate_injected OBJECT "${model}/archive_compensate.c")
    target_include_directories(acct_compensate_injected PRIVATE "${model}" "${PROJECT_SOURCE_DIR}/src/common")
    target_compile_options(acct_compensate_injected PRIVATE -include "${CMAKE_CURRENT_SOURCE_DIR}/archive_compensate_fault.h")
    target_compile_definitions(acct_compensate_injected PRIVATE ACCT_COMPENSATE_REDIRECT)
    ward_apply_flags(acct_compensate_injected)
    if(APPLE)
        target_compile_definitions(acct_compensate_injected PRIVATE _DARWIN_C_SOURCE)
    endif()
    acct_model_test(archive_compensate_restart ${archive_home_core} "${model}/archive_delivery.c" $<TARGET_OBJECTS:acct_compensate_injected>)
    list(APPEND archive_home_core "${model}/archive_compensate.c")
    acct_model_test(archive_home_restart ${archive_home_core} $<TARGET_OBJECTS:acct_delivery_injected>)
    acct_model_test(archive_lifecycle_restart ${archive_home_core} $<TARGET_OBJECTS:acct_delivery_injected>)
    foreach(name IN ITEMS archive_home archive_home_vectors archive_release archive_release_restart archive_lifecycle archive_lifecycle_vectors archive_retire archive_compensate archive_peer archive_peer_restart archive_cross)
        acct_model_test(${name} ${archive_home_core} "${model}/archive_delivery.c")
    endforeach()
    foreach(name IN ITEMS archive_admin archive_admin_vectors)
        acct_model_test(${name} ${archive_home_core} "${model}/archive_delivery.c" "${model}/archive_admin.c")
    endforeach()
    foreach(name IN ITEMS archive_import archive_import_vectors)
        acct_model_test(${name} ${archive_home_core} "${model}/archive_delivery.c" "${model}/archive_admin.c" "${model}/archive_import.c")
    endforeach()
    foreach(name IN ITEMS archive_path archive_path_vectors)
        acct_model_test(${name} ${archive_home_core} "${model}/archive_delivery.c" "${model}/archive_admin.c"
            "${model}/archive_import.c" "${model}/option_policy.c" "${model}/group_cli.c" "${model}/archive_path.c")
    endforeach()
    acct_model_test(storage "${model}/storage.c")
    acct_model_test(journal "${model}/journal.c" "${model}/transaction.c" "${model}/storage.c")
    acct_model_test(home_stage "${model}/home_stage.c" "${model}/storage.c")
    acct_model_test(home_gate "${model}/home_gate.c" "${model}/home.c" "${model}/home_stage.c"
        "${model}/storage.c" "${model}/journal.c" "${model}/transaction.c" "${model}/home_plan.c"
        "${model}/command.c" "${model}/defaults.c" "${model}/user_defaults.c")
    foreach(name IN ITEMS storage journal home_stage home_gate archive archive_dispatch archive_restart archive_ledger archive_failcmd archive_home archive_home_restart archive_home_vectors archive_release archive_release_restart archive_lifecycle archive_lifecycle_vectors archive_lifecycle_restart archive_retire archive_retire_restart archive_compensate archive_compensate_restart archive_peer archive_peer_restart archive_cross archive_cross_restart archive_admin archive_admin_vectors archive_import archive_import_vectors archive_path archive_path_vectors)
        target_link_libraries(acct_${name} PRIVATE dev02_common dev01_common Threads::Threads)
        set_tests_properties(acct.${name} PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 90)
        if(APPLE)
            target_compile_definitions(acct_${name} PRIVATE _DARWIN_C_SOURCE)
        endif()
    endforeach()
    include(faults.cmake)
    include(storage_faults.cmake)
    include(home_stage_faults.cmake)
endif()

if(WARD_DEV06_PREVIEW)
    set(credential_core "${model}/credential.c" "${model}/policy.c")
    set(batch_core ${domain_core} ${credential_core} "${model}/batch.c"
        "${model}/batch_failure.c" "${model}/failure.c")
    acct_model_test(credential ${credential_core} "${model}/inventory.c" "${model}/identity.c")
    acct_model_test(batch ${batch_core})
    foreach(name IN ITEMS archive_batch archive_batch_restart)
        acct_model_test(${name} ${batch_core} ${archive_core})
        set_tests_properties(acct.${name} PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 90)
        if(APPLE)
            target_compile_definitions(acct_${name} PRIVATE _DARWIN_C_SOURCE)
        endif()
    endforeach()
    acct_model_test(chpasswd ${batch_core} "${model}/command.c" "${model}/usage.c" "${model}/chpasswd.c")
    foreach(name IN ITEMS credential batch chpasswd archive_batch archive_batch_restart)
        target_link_libraries(acct_${name} PRIVATE dev03_engine dev02_common dev01_common Threads::Threads)
    endforeach()
endif()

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

if(WARD_DEV09_FUZZ)
    foreach(name IN ITEMS files defaults user_defaults)
        if(name STREQUAL "files")
            set(readers "${model}/records.c" "${model}/verify.c")
        elseif(name STREQUAL "user_defaults")
            set(readers "${model}/defaults.c" "${model}/user_defaults.c" "${model}/records.c")
        else()
            set(readers "${model}/defaults.c")
        endif()
        add_executable(acct_fuzz_${name} "fuzz/${name}.c" ${readers})
        target_include_directories(acct_fuzz_${name} PRIVATE "${model}")
        ward_apply_flags(acct_fuzz_${name})
        target_compile_options(acct_fuzz_${name} PRIVATE -fsanitize=fuzzer-no-link)
        target_link_options(acct_fuzz_${name} PRIVATE -fsanitize=fuzzer)
        add_test(NAME acct.fuzz_${name} COMMAND acct_fuzz_${name} -runs=10000 -seed=17)
        set_tests_properties(acct.fuzz_${name} PROPERTIES LABELS acct TIMEOUT 60)
    endforeach()
endif()

set(acct_sources "${CMAKE_CURRENT_SOURCE_DIR}/pre05_settings.c"
    "${CMAKE_CURRENT_SOURCE_DIR}/pre04_capacity.c"
    "${CMAKE_CURRENT_SOURCE_DIR}/pre04_budget.c" "${CMAKE_CURRENT_SOURCE_DIR}/pre04_alloc.h"
    "${CMAKE_CURRENT_SOURCE_DIR}/pre03_binding.c"
    "${CMAKE_CURRENT_SOURCE_DIR}/pre03_consumer.c"
    "${model}/verify.c" "${model}/domain_internal.h" "${model}/domain_state.h"
    "${CMAKE_CURRENT_SOURCE_DIR}/option_policy_vectors.c"
    "${CMAKE_CURRENT_SOURCE_DIR}/archive_batch_fixture.h" "${CMAKE_CURRENT_SOURCE_DIR}/archive_batch_restart.c"
    "${model}/batch_failure.h" "${model}/batch_failure.c" "${CMAKE_CURRENT_SOURCE_DIR}/archive_batch.c"
    "${CMAKE_CURRENT_SOURCE_DIR}/archive_delivery_fault.h"
    "${model}/archive_seal.h" "${model}/archive_seal.c" "${model}/home_tree.h"
    "${model}/archive_path.h" "${model}/archive_path.c"
    "${CMAKE_CURRENT_SOURCE_DIR}/archive_path.c" "${CMAKE_CURRENT_SOURCE_DIR}/archive_path_vectors.c"
    "${model}/archive_admin_internal.h" "${model}/archive_import.h" "${model}/archive_import.c"
    "${CMAKE_CURRENT_SOURCE_DIR}/archive_import.c" "${CMAKE_CURRENT_SOURCE_DIR}/archive_import_vectors.c"
    "${model}/archive_admin.h" "${model}/archive_admin.c"
    "${CMAKE_CURRENT_SOURCE_DIR}/archive_admin.c" "${CMAKE_CURRENT_SOURCE_DIR}/archive_admin_vectors.c"
    "${model}/archive_cross.h" "${model}/archive_cross.c" "${CMAKE_CURRENT_SOURCE_DIR}/archive_cross.c"
    "${CMAKE_CURRENT_SOURCE_DIR}/archive_cross_fault.h" "${CMAKE_CURRENT_SOURCE_DIR}/archive_cross_restart.c"
    "${CMAKE_CURRENT_SOURCE_DIR}/archive_lifecycle_fixture.h"
    "${model}/archive_peer.h" "${model}/archive_peer_internal.h" "${model}/archive_peer.c"
    "${CMAKE_CURRENT_SOURCE_DIR}/archive_peer_fixture.h" "${CMAKE_CURRENT_SOURCE_DIR}/archive_peer_restart.c"
    "${CMAKE_CURRENT_SOURCE_DIR}/archive_peer.c"
    "${model}/archive_compensate.h" "${model}/archive_compensate.c" "${CMAKE_CURRENT_SOURCE_DIR}/archive_compensate.c"
    "${CMAKE_CURRENT_SOURCE_DIR}/archive_compensate_fault.h" "${CMAKE_CURRENT_SOURCE_DIR}/archive_compensate_restart.c"
    "${model}/archive_retire.h" "${model}/archive_retire.c" "${CMAKE_CURRENT_SOURCE_DIR}/archive_retire.c"
    "${CMAKE_CURRENT_SOURCE_DIR}/archive_retire_fault.h" "${CMAKE_CURRENT_SOURCE_DIR}/archive_retire_restart.c"
    "${model}/archive_lifecycle.h" "${model}/archive_lifecycle.c" "${CMAKE_CURRENT_SOURCE_DIR}/archive_lifecycle.c"
    "${CMAKE_CURRENT_SOURCE_DIR}/archive_lifecycle_vectors.c" "${CMAKE_CURRENT_SOURCE_DIR}/archive_lifecycle_restart.c"
    "${model}/archive_release.h" "${model}/archive_release.c" "${CMAKE_CURRENT_SOURCE_DIR}/archive_release.c"
    "${CMAKE_CURRENT_SOURCE_DIR}/archive_release_fixture.h" "${CMAKE_CURRENT_SOURCE_DIR}/archive_release_restart.c"
    "${model}/archive_home.h" "${model}/archive_home.c" "${model}/archive_delivery.c"
    "${CMAKE_CURRENT_SOURCE_DIR}/archive_home_fixture.h" "${CMAKE_CURRENT_SOURCE_DIR}/archive_home.c"
    "${CMAKE_CURRENT_SOURCE_DIR}/archive_home_restart.c" "${CMAKE_CURRENT_SOURCE_DIR}/archive_home_vectors.c"
    "${model}/archive_book.h" "${model}/archive_book.c" "${model}/ledger_internal.h"
    "${CMAKE_CURRENT_SOURCE_DIR}/archive_ledger_fixture.h" "${CMAKE_CURRENT_SOURCE_DIR}/archive_failcmd_fixture.h"
    "${model}/archive_codec.h" "${model}/archive_codec.c" "${model}/journal_io.h"
    "${CMAKE_CURRENT_SOURCE_DIR}/archive_dispatch.c" "${CMAKE_CURRENT_SOURCE_DIR}/archive_fixture.h"
    "${CMAKE_CURRENT_SOURCE_DIR}/archive_restart.c" "${CMAKE_CURRENT_SOURCE_DIR}/archive_fault.h"
    "${CMAKE_CURRENT_SOURCE_DIR}/groups.c" "${CMAKE_CURRENT_SOURCE_DIR}/group_vectors.inc"
    "${CMAKE_CURRENT_SOURCE_DIR}/group_help_vectors.inc"
    "${CMAKE_CURRENT_SOURCE_DIR}/home_vectors.inc"
    "${CMAKE_CURRENT_SOURCE_DIR}/platform.c" "${CMAKE_CURRENT_SOURCE_DIR}/contract.c"
    "${CMAKE_CURRENT_SOURCE_DIR}/contract/ward/acct.h"
    "${CMAKE_CURRENT_SOURCE_DIR}/fuzz/files.c" "${CMAKE_CURRENT_SOURCE_DIR}/fuzz/defaults.c"
    "${CMAKE_CURRENT_SOURCE_DIR}/fuzz/user_defaults.c")
foreach(module IN ITEMS records identity inventory diagnose defaults image policy failure transaction
        domain archive archive_ledger archive_failcmd storage home_stage home_plan home_gate journal executor ledger credential batch command option_policy dispatch group_cli failcmd preflight chpasswd usage user_defaults age_display sort home)
    list(APPEND acct_sources "${model}/${module}.c" "${model}/${module}.h"
        "${CMAKE_CURRENT_SOURCE_DIR}/${module}.c")
endforeach()
foreach(source IN LISTS acct_sources)
    get_filename_component(name "${source}" NAME)
    get_filename_component(parent "${source}" DIRECTORY)
    get_filename_component(dir "${parent}" NAME)
    add_test(NAME acct.source_${dir}_${name} COMMAND "${CMAKE_COMMAND}"
        "-DINPUT=${source}" -P "${PROJECT_SOURCE_DIR}/cmake/check_source.cmake")
    set_tests_properties(acct.source_${dir}_${name} PROPERTIES LABELS acct TIMEOUT 10)
endforeach()

find_package(Python3 3.9 REQUIRED COMPONENTS Interpreter)
# Test the actual HOST parser against exactly the reviewed inventory.
add_executable(acct_pre05_settings pre05_settings.c "${model}/defaults.c")
target_include_directories(acct_pre05_settings PRIVATE "${model}" ../harness)
ward_apply_flags(acct_pre05_settings)
add_test(NAME acct.pre05_settings COMMAND "${Python3_EXECUTABLE}" -B
    "${CMAKE_CURRENT_SOURCE_DIR}/pre05_settings.py" --probe "$<TARGET_FILE:acct_pre05_settings>")
set_tests_properties(acct.pre05_settings PROPERTIES LABELS acct TIMEOUT 20)
foreach(name IN ITEMS catalog recovery command_scope evidence pre03 pre05 pre06 entry admission intake platform_matrix)
    add_test(NAME acct.${name} COMMAND "${Python3_EXECUTABLE}" -B
        "${CMAKE_CURRENT_SOURCE_DIR}/${name}.py")
    set_tests_properties(acct.${name} PROPERTIES LABELS acct TIMEOUT 20)
endforeach()
foreach(name IN ITEMS admission intake)
    add_test(NAME acct.${name}_self_test COMMAND "${Python3_EXECUTABLE}" -B
        "${CMAKE_CURRENT_SOURCE_DIR}/${name}.py" --self-test)
    set_tests_properties(acct.${name}_self_test PROPERTIES LABELS acct TIMEOUT 20)
endforeach()
