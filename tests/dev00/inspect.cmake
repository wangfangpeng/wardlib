# Inspect the actual build tree. A declaration in the profile is not a deliverable.
file(GLOB_RECURSE products LIST_DIRECTORIES FALSE
    "${BUILD}/libward*" "${BUILD}/libcrack*" "${BUILD}/libpwquality*"
    "${BUILD}/libpam*" "${BUILD}/libacct*" "${BUILD}/*.pc" "${ROOT}/include/*.h")
# The source header is opt-in and never installed. Allow only the requested
# isolated artifacts. An unexpected file in any other directory is a failure.
list(REMOVE_ITEM products "${ROOT}/include/ward/acct.h")
if(PREVIEW)
    list(REMOVE_ITEM products "${BUILD}/acct/lib/pkgconfig/libacct.pc")
    if(STATIC)
        list(REMOVE_ITEM products "${BUILD}/acct/lib/libacct.a")
    endif()
    if(SHARED)
        list(REMOVE_ITEM products "${BUILD}/acct/lib/libacct${SUFFIX}")
    endif()
endif()
if(products)
    message(FATAL_ERROR "Unexpected DEV-00 product: ${products}")
endif()
file(GLOB_RECURSE scripts "${BUILD}/cmake_install.cmake")
foreach(script IN LISTS scripts)
    file(READ "${script}" contents)
    if(contents MATCHES "file[(]INSTALL")
        message(FATAL_ERROR "Unexpected install rule: ${script}")
    endif()
endforeach()
