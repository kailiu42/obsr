/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Trusted drop-only launcher, not part of the fixture RPM. */
#define _GNU_SOURCE
#include <grp.h>
#include <linux/capability.h>
#include <stdio.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>

#define FIXTURE_ID 65534
#define CHOWN_BIT (1U << CAP_CHOWN)

static int capture_before(void)
{
    char line[4096];
    FILE *status = fopen("/proc/self/status", "r");
    if (!status)
        return -1;
    while (fgets(line, sizeof line, status)) {
        if (fputs(line, stderr) == EOF) {
            fclose(status);
            return -1;
        }
    }
    int error = ferror(status);
    return fclose(status) != 0 || error || fflush(stderr) != 0 ? -1 : 0;
}

int main(int argc, char **argv)
{
    const char *target = "/usr/bin/obsr-native-pod-capped";
    unsigned int keep = CHOWN_BIT;
    if (argc != 2) {
        fputs("expected capped, control, or empty\n", stderr);
        return 1;
    }
    if (strcmp(argv[1], "control") == 0)
        target = "/usr/bin/obsr-native-pod-control";
    else if (strcmp(argv[1], "empty") == 0)
        keep = 0;
    else if (strcmp(argv[1], "capped") != 0) {
        fputs("expected capped, control, or empty\n", stderr);
        return 1;
    }

    struct __user_cap_header_struct header = {_LINUX_CAPABILITY_VERSION_3, 0};
    struct __user_cap_data_struct caps[2];
    if (getuid() != 0 || geteuid() != 0 || prctl(PR_GET_NO_NEW_PRIVS, 0L, 0L, 0L, 0L) != 1 ||
        prctl(PR_GET_SECCOMP, 0L, 0L, 0L, 0L) != 2 ||
        syscall(SYS_capget, &header, caps) != 0 || (caps[0].permitted & CHOWN_BIT) == 0) {
        fputs("requires the reviewed namespace-local NNP/seccomp launcher context\n", stderr);
        return 1;
    }
    if (prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0L, 0L, 0L) != 0 ||
        prctl(PR_SET_KEEPCAPS, 1L, 0L, 0L, 0L) != 0 ||
        setgroups(0, NULL) != 0 || setresgid(FIXTURE_ID, FIXTURE_ID, FIXTURE_ID) != 0 ||
        setresuid(FIXTURE_ID, FIXTURE_ID, FIXTURE_ID) != 0) {
        perror("drop launcher identity");
        return 1;
    }
    if (syscall(SYS_capget, &header, caps) != 0 || (caps[0].permitted & keep) != keep) {
        fputs("cannot restrict the existing permitted capability set\n", stderr);
        return 1;
    }
    memset(caps, 0, sizeof caps);
    caps[0].permitted = keep;
    if (syscall(SYS_capset, &header, caps) != 0 || capture_before() != 0) {
        perror("drop launcher capabilities or capture status");
        return 1;
    }
    char *const args[] = {(char *)target, NULL};
    char *const env[] = {NULL};
    execve(target, args, env);
    perror("execute installed status fixture");
    return 1;
}
