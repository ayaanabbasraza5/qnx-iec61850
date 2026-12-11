# Our applications, built against an existing libiec61850 build tree.
#   cmake -S apps -B <dir> -DLIBIEC61850_SRC=<patched source> -DLIBIEC61850_BUILD=<its build dir>
#   (add -DCMAKE_TOOLCHAIN_FILE=cmake/qnx800-x86_64.cmake for QNX)
# SPDX-License-Identifier: GPL-3.0-or-later
cmake_minimum_required(VERSION 3.16)
project(qnx_iec61850_apps C)
set(CMAKE_C_STANDARD 99)

if(NOT LIBIEC61850_SRC OR NOT LIBIEC61850_BUILD)
    message(FATAL_ERROR "Set LIBIEC61850_SRC and LIBIEC61850_BUILD")
endif()

set(S ${LIBIEC61850_SRC})
set(IEC_INCLUDES
    ${LIBIEC61850_BUILD}/config
    ${S}/src/common/inc ${S}/src/goose ${S}/src/sampled_values ${S}/src/r_session
    ${S}/src/hal/inc ${S}/hal/inc ${S}/src/iec61850/inc ${S}/src/mms/inc ${S}/src/logging)
set(IEC_LIBS ${LIBIEC61850_BUILD}/src/libiec61850.a ${LIBIEC61850_BUILD}/hal/libhal.a)
if(CMAKE_SYSTEM_NAME MATCHES "QNX")
    list(APPEND IEC_LIBS socket m)
else()
    list(APPEND IEC_LIBS pthread m)
endif()

foreach(app goose_demo_pub goose_demo_sub)
    add_executable(${app} goose-demo/${app}.c)
    target_include_directories(${app} PRIVATE ${IEC_INCLUDES})
    target_link_libraries(${app} PRIVATE ${IEC_LIBS})
    target_compile_options(${app} PRIVATE -Wall -Wextra)
endforeach()
