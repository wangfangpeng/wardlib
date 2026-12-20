# Private HOST adapter previews. Keep installed names and public targets reserved.
if(APPLE)
    set_source_files_properties(paths.c read.c identity.c PROPERTIES COMPILE_DEFINITIONS _DARWIN_C_SOURCE)
endif()

# Synthetic fixture only. A product path belongs to the future image manifest.
set(preview_dict "${CMAKE_CURRENT_BINARY_DIR}/fixtures/baseline.wdict")
file(MAKE_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/fixtures")
file(CHMOD "${CMAKE_CURRENT_BINARY_DIR}/fixtures" PERMISSIONS OWNER_READ OWNER_WRITE OWNER_EXECUTE)
add_custom_command(OUTPUT "${preview_dict}"
    COMMAND dev05_cli -o "${preview_dict}" "${PROJECT_SOURCE_DIR}/tests/dev08/words.txt"
    DEPENDS dev05_cli "${PROJECT_SOURCE_DIR}/tests/dev08/words.txt" VERBATIM)
add_custom_target(dev08_fixture DEPENDS "${preview_dict}")
set(legacy_sources legacy.c paths.c identity.c)
function(compat_library adapter)
    foreach(kind IN ITEMS STATIC SHARED)
        if(WARD_BUILD_${kind})
            set(target "dev08_${adapter}_${kind}")
            add_library(${target} ${kind} ${ARGN})
            ward_apply_flags(${target})
            add_dependencies(${target} dev08_fixture)
            target_compile_definitions(${target} PRIVATE WARD_COMPAT_DICTIONARY="${preview_dict}")
            target_include_directories(${target} PUBLIC include PRIVATE ../common ../wardlib)
            target_link_libraries(${target} PRIVATE dev03_engine)
        endif()
    endforeach()
endfunction()

if(ENABLE_CRACKLIB_COMPAT)
    compat_library(crack crack.c ${legacy_sources})
endif()
if(ENABLE_PWQUALITY_COMPAT)
    compat_library(quality settings.c read.c diagnostic.c paths.c)
endif()

foreach(file IN ITEMS include/crack.h legacy.h identity.c legacy.c crack.c include/pwquality.h quality.h settings.c read.c diagnostic.c paths.c paths.h)
    string(REPLACE "/" "." check "${file}")
    add_test(NAME dev08.source.${check} COMMAND "${CMAKE_COMMAND}"
        "-DINPUT=${CMAKE_CURRENT_SOURCE_DIR}/${file}" -P "${PROJECT_SOURCE_DIR}/cmake/check_source.cmake")
    set_tests_properties(dev08.source.${check} PROPERTIES LABELS dev08)
endforeach()
