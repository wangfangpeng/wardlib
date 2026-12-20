# Private HOST adapter previews. Keep installed names and public targets reserved.
if(APPLE)
    set_source_files_properties(paths.c read.c PROPERTIES COMPILE_DEFINITIONS _DARWIN_C_SOURCE)
endif()

function(compat_library adapter)
    foreach(kind IN ITEMS STATIC SHARED)
        if(WARD_BUILD_${kind})
            set(target "dev08_${adapter}_${kind}")
            add_library(${target} ${kind} ${ARGN})
            ward_apply_flags(${target})
            target_include_directories(${target} PUBLIC include PRIVATE ../common ../wardlib)
            target_link_libraries(${target} PRIVATE dev03_engine)
        endif()
    endforeach()
endfunction()

if(ENABLE_PWQUALITY_COMPAT)
    compat_library(quality settings.c read.c diagnostic.c paths.c)
endif()

foreach(file IN ITEMS include/pwquality.h quality.h settings.c read.c diagnostic.c paths.c paths.h)
    string(REPLACE "/" "." check "${file}")
    add_test(NAME dev08.source.${check} COMMAND "${CMAKE_COMMAND}"
        "-DINPUT=${CMAKE_CURRENT_SOURCE_DIR}/${file}" -P "${PROJECT_SOURCE_DIR}/cmake/check_source.cmake")
    set_tests_properties(dev08.source.${check} PROPERTIES LABELS dev08)
endforeach()
