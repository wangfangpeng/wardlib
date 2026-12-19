# Conservative lexical precheck, not a replacement for TST-07 symbol review.
if(NOT DEFINED INPUT)
    message(FATAL_ERROR "No INPUT for source check")
endif()
set(banned "gets|strcpy|strcat|sprintf|strtok|strlcpy|strlcat|arc4random[a-zA-Z0-9_]*")
file(READ "${INPUT}" contents)
if(contents MATCHES "(^|[^a-zA-Z0-9_])(${banned})([^a-zA-Z0-9_]|$)")
    message(FATAL_ERROR "Banned identifier ${CMAKE_MATCH_2} in ${INPUT}")
endif()
