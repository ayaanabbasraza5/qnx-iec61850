/*
 * mms_auth.h - ACSE password check for the relay's and breaker's MMS servers.
 *
 * The password is read from a file at start-up (one line). A client must send
 * it as the ACSE "password" authentication value when it opens the MMS
 * association, or the association is refused. Without TLS the password
 * crosses the network in clear text (IEC 62351-4 adds TLS; not done here).
 *
 * Copyright 2026 Syed Ayaan Abbas. SPDX-License-Identifier: GPL-3.0-or-later
 */
#ifndef MMS_AUTH_H
#define MMS_AUTH_H

#include "iec61850_server.h"

/* Read the password file and install the authenticator on the server.
 * name is used in log lines ("relay", "breaker"). Returns 0 or -1. */
int mms_auth_install(IedServer server, const char* path, const char* name);

/* Number of refused associations so far. */
unsigned mms_auth_refused(void);

#endif
