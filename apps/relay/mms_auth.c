/*
 * mms_auth.c - ACSE password check for the relay's and breaker's MMS servers.
 * See mms_auth.h.
 *
 * Copyright 2026 Syed Ayaan Abbas. SPDX-License-Identifier: GPL-3.0-or-later
 */
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>
#include <sys/slog2.h>

#include "mms_auth.h"
#include "qnx_rt.h"

#define PW_MAX 128

static char password[PW_MAX];
static size_t passwordLen;
static const char* who = "mms";
static atomic_uint refused;

/* Compare without an early exit, so the time taken does not depend on how
 * many leading bytes match. */
static int
sameBytes(const uint8_t* a, size_t na, const char* b, size_t nb)
{
    unsigned diff = (unsigned) (na ^ nb);
    for (size_t i = 0; i < nb; i++)
        diff |= (unsigned) ((i < na ? a[i] : 0) ^ (uint8_t) b[i]);
    return diff == 0;
}

static bool
authenticator(void* param, AcseAuthenticationParameter auth, void** securityToken, IsoApplicationReference* appRef)
{
    (void) param;
    (void) appRef;
    bool ok = auth != NULL && auth->mechanism == ACSE_AUTH_PASSWORD &&
              sameBytes(auth->value.password.octetString, (size_t) auth->value.password.passwordLength,
                        password, passwordLen);
    if (ok) {
        *securityToken = (void*) password;
        return true;
    }
    unsigned n = atomic_fetch_add(&refused, 1) + 1;
    if (n <= 10 || n % 100 == 0)
        rt_log(SLOG2_WARNING, "%s: MMS association refused: %s (%u refused so far)", who,
               auth == NULL || auth->mechanism != ACSE_AUTH_PASSWORD ? "no password" : "wrong password", n);
    return false;
}

int
mms_auth_install(IedServer server, const char* path, const char* name)
{
    who = name;
    FILE* f = fopen(path, "r");
    if (f == NULL) {
        rt_log(SLOG2_ERROR, "%s: cannot read the MMS password file %s", name, path);
        return -1;
    }
    if (fgets(password, sizeof(password), f) == NULL)
        password[0] = '\0';
    fclose(f);
    password[strcspn(password, "\r\n")] = '\0';
    passwordLen = strlen(password);
    if (passwordLen < 8) {
        rt_log(SLOG2_ERROR, "%s: MMS password in %s is shorter than 8 characters", name, path);
        return -1;
    }
    IedServer_setAuthenticator(server, authenticator, NULL);
    rt_log(SLOG2_INFO, "%s: MMS clients must send the ACSE password from %s (clear text without TLS)", name, path);
    return 0;
}

unsigned
mms_auth_refused(void)
{
    return atomic_load(&refused);
}
