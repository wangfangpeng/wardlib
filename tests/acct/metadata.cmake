# Candidate only, with no installed package or generated .pc in the build.
set(WARD_PC_PREFIX "/host-preview")
set(WARD_PC_VERSION "0.0.0")
file(READ "${CMAKE_CURRENT_LIST_DIR}/../../cmake/pkgconfig/libacct.pc.in" template)
foreach(WARD_PC_LIBDIR IN ITEMS lib lib64)
    string(CONFIGURE "${template}" rendered @ONLY)
    foreach(field IN ITEMS "prefix=/host-preview" "libdir=\${prefix}/${WARD_PC_LIBDIR}"
            "includedir=\${prefix}/include" "Name: libacct" "Version: 0.0.0"
            "Libs: -L\${libdir} -lacct" "Requires.private: libward"
            "Libs.private: -lcrypt -pthread" "Cflags: -I\${includedir}")
        string(FIND "\n${rendered}\n" "\n${field}\n" offset)
        if(offset EQUAL -1)
            message(FATAL_ERROR "Missing or incorrect libacct field ${field}")
        endif()
    endforeach()
    if(rendered MATCHES "@[A-Za-z_0-9]+@|(^|[^A-Za-z0-9_])(-l|lib)?(pam|pwquality|crack)")
        message(FATAL_ERROR "Unresolved variable or forbidden dependency")
    endif()
endforeach()
