find_package(Threads REQUIRED)
engine_reject(dev06)
engine_test(dev06 check)
engine_test(dev06 rules dev05_pack)
target_include_directories(dev06_rules PRIVATE "${PROJECT_SOURCE_DIR}/src/tools")
if(APPLE)
    target_compile_definitions(dev06_rules PRIVATE _DARWIN_C_SOURCE)
endif()
# Optional E05 sampling fixture. No timing thresholds in the CTest suite.
add_executable(dev06_host_sample EXCLUDE_FROM_ALL host_sample.c)
ward_apply_flags(dev06_host_sample)
target_include_directories(dev06_host_sample PRIVATE ../harness
    "${PROJECT_SOURCE_DIR}/src/common" "${PROJECT_SOURCE_DIR}/src/wardlib"
    "${PROJECT_SOURCE_DIR}/src/tools")
target_link_libraries(dev06_host_sample PRIVATE dev05_pack dev03_engine Threads::Threads)
if(APPLE)
    target_compile_definitions(dev06_host_sample PRIVATE _DARWIN_C_SOURCE)
endif()
