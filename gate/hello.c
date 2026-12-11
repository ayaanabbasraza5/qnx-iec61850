/* Gate test: proves a qcc-built binary runs on the QNX 8.0 guest. */
#include <stdio.h>
#include <sys/utsname.h>
#include <sys/neutrino.h>

int main(void)
{
    struct utsname u;
    if (uname(&u) != 0) {
        perror("uname");
        return 1;
    }
    printf("Hello from QNX! sysname=%s release=%s machine=%s nodename=%s\n",
           u.sysname, u.release, u.machine, u.nodename);
    printf("_NTO_VERSION=%d\n", _NTO_VERSION);
    return 0;
}
