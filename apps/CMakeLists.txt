# The project's applications, built against an existing libiec61850 build tree.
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

# Hardening. qcc already links with full RELRO, stack
# canaries, PIE and NX (qchecksec, evidence/hardening.txt). For QNX the build adds
# _FORTIFY_SOURCE=2, makes format-string misuse an error and records the flags
# in the binary (.GCC.command.line). The host build is
# left alone: Ubuntu's gcc already sets _FORTIFY_SOURCE itself.
if(CMAKE_SYSTEM_NAME MATCHES "QNX")
    add_compile_options(-Wformat -Werror=format-security -frecord-gcc-switches)
    add_compile_definitions(_FORTIFY_SOURCE=2)
endif()

foreach(app goose_demo_pub goose_demo_sub)
    add_executable(${app} goose-demo/${app}.c)
    target_include_directories(${app} PRIVATE ${IEC_INCLUDES})
    target_link_libraries(${app} PRIVATE ${IEC_LIBS})
    target_compile_options(${app} PRIVATE -Wall -Wextra)
endforeach()

# MMS client tool: host and QNX.
add_executable(mmsctl relay/mmsctl.c)
target_include_directories(mmsctl PRIVATE ${IEC_INCLUDES})
target_link_libraries(mmsctl PRIVATE ${IEC_LIBS})
target_compile_options(mmsctl PRIVATE -Wall -Wextra)

# QNX only: relay, breaker (pulses, slog2), the /dev/goose guard and the probe.
# relay and breaker link hal_goosedev.c before libhal.a, so the library's BPF
# Ethernet layer is replaced by /dev/goose client code: they never open BPF.
if(CMAKE_SYSTEM_NAME MATCHES "QNX")
    foreach(app relay breaker)
        add_executable(${app} relay/${app}.c relay/qnx_rt.c relay/mms_auth.c goose-guard/hal_goosedev.c)
        target_include_directories(${app} PRIVATE ${IEC_INCLUDES} goose-guard)
        target_link_libraries(${app} PRIVATE ${IEC_LIBS} slog2)
        target_compile_options(${app} PRIVATE -Wall -Wextra)
    endforeach()
    # goose_auth.c and goose_mac_openssl.c: optional GOOSE authentication (-k),
    # HMAC-SHA256 from the SDP's OpenSSL 3 libcrypto (Apache-2.0).
    add_executable(goose_guard goose-guard/goose_guard.c goose-guard/goose_hdr.c goose-guard/goose_auth.c
                   goose-guard/goose_mac_openssl.c goose-guard/goose_state.c)
    target_link_libraries(goose_guard PRIVATE socket slog2 secpol crypto)
    target_compile_options(goose_guard PRIVATE -Wall -Wextra)
    add_executable(goose_top goose-guard/goose_top.c)
    target_compile_options(goose_top PRIVATE -Wall -Wextra)
    add_executable(goose_hang goose-guard/goose_hang.c)
    target_compile_options(goose_hang PRIVATE -Wall -Wextra)
    add_executable(net_probe goose-guard/net_probe.c)
    target_include_directories(net_probe PRIVATE goose-guard)
    target_compile_options(net_probe PRIVATE -Wall -Wextra)
endif()
