find_package(Threads REQUIRED)
engine_reject(dev07)
engine_test(dev07 strength)
engine_test(dev07 limits)
# The regular archive always uses the real entropy source and verifier.
add_library(dev07_injected OBJECT "${PROJECT_SOURCE_DIR}/src/wardlib/generate.c")
ward_apply_flags(dev07_injected)
target_include_directories(dev07_injected PRIVATE "${PROJECT_SOURCE_DIR}/src/common")
target_compile_definitions(dev07_injected PRIVATE ward_generate=limited_generate
    ward_rand_bytes=controlled_bytes ward_check_view=observed_check ward_memzero=controlled_wipe)
target_sources(dev07_limits PRIVATE $<TARGET_OBJECTS:dev07_injected>)
