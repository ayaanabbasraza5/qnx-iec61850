/*
 * mmsctl.c - small IEC 61850 MMS client for the demo (runs on the host or on QNX).
 *
 * Usage:
 *   mmsctl <host> <port> read  <ref> <FC>                 print one value
 *   mmsctl <host> <port> write <ref> <FC> float|int|bool <value>
 *   mmsctl <host> <port> operate <DO ref> true|false|<int>
 *                     control (ctlVal); selects first (SBOw) when the object's
 *                     control model is select-before-operate
 *   mmsctl <host> <port> operate-noselect <DO ref> true|false|<int>
 *                     operate without a select (negative test for SBO objects)
 * Password: if the environment variable MMS_PASSWORD is set, mmsctl sends it
 * as the ACSE password when it opens the association (clear text without TLS).
 * It is read from the environment so that it does not show in the process list.
 * Examples:
 *   mmsctl 127.0.0.1 10102 write QNXRelayA/GGIO1.SimA.setMag.f SP float 800
 *   mmsctl 127.0.0.1 10103 read  QNXBreakerB/XCBR1.Pos.stVal ST
 *   mmsctl 127.0.0.1 10103 operate QNXBreakerB/XCBR1.Pos true
 *   mmsctl 127.0.0.1 10102 operate QNXRelayA/LLN0.Mod 3
 * Exit status 0 on success, 1 on usage error, 2 on connect error, 3 on a
 * failed service.
 *
 * Copyright 2026 Syed Ayaan Abbas. SPDX-License-Identifier: GPL-3.0-or-later
 */
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "iec61850_client.h"

static int
usage(void)
{
    fprintf(stderr, "usage: mmsctl <host> <port> read <ref> <FC>\n"
                    "       mmsctl <host> <port> write <ref> <FC> float|int|bool <value>\n"
                    "       mmsctl <host> <port> operate|operate-noselect <DO ref> true|false|<int>\n"
                    "       (MMS_PASSWORD in the environment: ACSE password)\n");
    return 1;
}

int
main(int argc, char** argv)
{
    if (argc < 5)
        return usage();
    const char* host = argv[1];
    int port = atoi(argv[2]);
    const char* cmd = argv[3];
    const char* ref = argv[4];

    IedClientError err;
    IedConnection con = IedConnection_create();
    IedConnection_setConnectTimeout(con, 3000);
    IedConnection_setRequestTimeout(con, 3000);
    char* pw = getenv("MMS_PASSWORD");
    if (pw != NULL && pw[0] != '\0') {
        IsoConnectionParameters params = MmsConnection_getIsoConnectionParameters(IedConnection_getMmsConnection(con));
        AcseAuthenticationParameter auth = AcseAuthenticationParameter_create();
        AcseAuthenticationParameter_setAuthMechanism(auth, ACSE_AUTH_PASSWORD);
        AcseAuthenticationParameter_setPassword(auth, pw);
        IsoConnectionParameters_setAcseAuthenticationParameter(params, auth);
    }
    IedConnection_connect(con, &err, host, port);
    if (err != IED_ERROR_OK) {
        printf("connect %s:%d failed: %s\n", host, port, IedClientError_toString(err));
        IedConnection_destroy(con);
        return 2;
    }

    int rc = 0;
    if (strcmp(cmd, "read") == 0 && argc == 6) {
        FunctionalConstraint fc = FunctionalConstraint_fromString(argv[5]);
        MmsValue* v = IedConnection_readObject(con, &err, ref, fc);
        if (err != IED_ERROR_OK || v == NULL) {
            printf("read %s [%s] failed: %s\n", ref, argv[5], IedClientError_toString(err));
            rc = 3;
        }
        else {
            char buf[256];
            if (MmsValue_getType(v) == MMS_BIT_STRING && MmsValue_getBitStringSize(v) == 2) {
                /* Dbpos: 01 = off (open), 10 = on (closed) */
                int pos = MmsValue_getBitStringAsIntegerBigEndian(v);
                snprintf(buf, sizeof(buf), "%s", pos == 2 ? "on (closed)" : pos == 1 ? "off (open)"
                                                 : pos == 0 ? "intermediate" : "bad-state");
            }
            else
                MmsValue_printToBuffer(v, buf, sizeof(buf));
            printf("%s [%s] = %s\n", ref, argv[5], buf);
            MmsValue_delete(v);
        }
    }
    else if (strcmp(cmd, "write") == 0 && argc == 8) {
        FunctionalConstraint fc = FunctionalConstraint_fromString(argv[5]);
        MmsValue* v = NULL;
        if (strcmp(argv[6], "float") == 0)
            v = MmsValue_newFloat((float) atof(argv[7]));
        else if (strcmp(argv[6], "int") == 0)
            v = MmsValue_newIntegerFromInt32(atoi(argv[7]));
        else if (strcmp(argv[6], "bool") == 0)
            v = MmsValue_newBoolean(strcmp(argv[7], "true") == 0);
        if (v == NULL) {
            IedConnection_close(con);
            IedConnection_destroy(con);
            return usage();
        }
        IedConnection_writeObject(con, &err, ref, fc, v);
        MmsValue_delete(v);
        if (err != IED_ERROR_OK) {
            printf("write %s [%s] = %s failed: %s\n", ref, argv[5], argv[7], IedClientError_toString(err));
            rc = 3;
        }
        else
            printf("write %s [%s] = %s ok\n", ref, argv[5], argv[7]);
    }
    else if ((strcmp(cmd, "operate") == 0 || strcmp(cmd, "operate-noselect") == 0) && argc == 6) {
        ControlObjectClient ctl = ControlObjectClient_create(ref, con);
        if (ctl == NULL) {
            printf("operate %s failed: control object not found\n", ref);
            rc = 3;
        }
        else {
            const char* a = argv[5];
            MmsValue* v = (strcmp(a, "true") == 0 || strcmp(a, "false") == 0)
                              ? MmsValue_newBoolean(strcmp(a, "true") == 0)
                              : MmsValue_newIntegerFromInt32(atoi(a));
            ControlModel model = ControlObjectClient_getControlModel(ctl);
            bool sbo = (model == CONTROL_MODEL_SBO_NORMAL || model == CONTROL_MODEL_SBO_ENHANCED);
            bool selected = true;
            if (sbo && strcmp(cmd, "operate") == 0) {
                selected = (model == CONTROL_MODEL_SBO_ENHANCED) ? ControlObjectClient_selectWithValue(ctl, v)
                                                                 : ControlObjectClient_select(ctl);
                if (!selected) {
                    printf("select %s ctlVal=%s refused by the server\n", ref, a);
                    rc = 3;
                }
            }
            if (selected) {
                if (ControlObjectClient_operate(ctl, v, 0))
                    printf("operate %s ctlVal=%s ok%s\n", ref, a, sbo && strcmp(cmd, "operate") == 0 ? " (after select)" : "");
                else {
                    printf("operate %s ctlVal=%s refused by the server%s\n", ref, a,
                           sbo && strcmp(cmd, "operate-noselect") == 0 ? " (no select)" : "");
                    rc = 3;
                }
            }
            MmsValue_delete(v);
            ControlObjectClient_destroy(ctl);
        }
    }
    else
        rc = usage();

    IedConnection_close(con);
    IedConnection_destroy(con);
    return rc;
}
