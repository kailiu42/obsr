// SPDX-License-Identifier: GPL-2.0-or-later
// Read-only UAPI bridge for rustix versions without statmount or NS_GET_MNTNS_ID.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

// Linux 6.8+ on x86-64 and aarch64. Do not guess alternate ABI numbers.
#ifndef SYS_statmount
#if defined(__x86_64__) || defined(__aarch64__)
#define SYS_statmount 457
#else
#error "Build with headers defining SYS_statmount for this architecture"
#endif
#endif
#ifndef NS_GET_MNTNS_ID
#define NS_GET_MNTNS_ID _IOR(0xb7, 5, uint64_t)
#endif
#ifndef STATX_MNT_ID_UNIQUE
#define STATX_MNT_ID_UNIQUE 0x4000U
#endif

struct mount_request {
    uint32_t size;
    uint32_t spare;
    uint64_t mount_id;
    uint64_t mask;
    uint64_t namespace_id;
};
_Static_assert(sizeof(struct mount_request) == 32, "Linux mnt_id_req version 1");

static uint64_t number(const char *value)
{
    if (*value == '\0' || strspn(value, "0123456789") != strlen(value)) {
        fputs("invalid mount inspector argument\n", stderr);
        exit(2);
    }
    errno = 0;
    uint64_t result = strtoull(value, NULL, 10);
    if (errno != 0) {
        perror("mount inspector argument");
        exit(2);
    }
    return result;
}

static int failure(const char *action)
{
    int cause = errno;
    perror(action);
    return cause == ESRCH || cause == ENOENT ? 3 : 1;
}

static int parent_fd(const char *number_string, int flags)
{
    char fd_link[80];
    int len = snprintf(fd_link, sizeof(fd_link), "/proc/%ld/fd/%" PRIu64,
                       (long)getppid(), number(number_string));
    if (len < 0 || (size_t)len >= sizeof(fd_link)) {
        errno = EINVAL;
        return -1;
    }
    return open(fd_link, flags | O_CLOEXEC);
}

static int send_id(uint64_t id)
{
    return fwrite(&id, sizeof(id), 1, stdout) == 1 && fflush(stdout) == 0 ? 0 : 1;
}

static int mount_id(int dir_fd, const char *path, int flags)
{
    struct statx result;
    if (statx(dir_fd, path, flags, STATX_MNT_ID_UNIQUE, &result) < 0)
        return failure("statx");
    if ((result.stx_mask & STATX_MNT_ID_UNIQUE) == 0) {
        fputs("kernel lacks unique mount IDs\n", stderr);
        return 1;
    }
    return send_id(result.stx_mnt_id);
}

int main(int argc, char **argv)
{
    if (geteuid() != 0) {
        fputs("mount inspector requires root\n", stderr);
        return 2;
    }
    if (argc == 3 && strcmp(argv[1], "namespace") == 0) {
        // The caller holds a live fd to procfs ns/mnt until we return. No
        // workload-specified path is accepted, and nsfs validates the ioctl.
        int fd = parent_fd(argv[2], O_RDONLY | O_NONBLOCK);
        if (fd < 0)
            return failure("open mount namespace descriptor");
        uint64_t id;
        int result = ioctl(fd, NS_GET_MNTNS_ID, &id);
        if (result < 0)
            return failure("NS_GET_MNTNS_ID");
        return send_id(id);
    }
    if (argc == 3 && strcmp(argv[1], "mount-id") == 0) {
        int fd = parent_fd(argv[2], O_PATH);
        if (fd < 0)
            return failure("open mount descriptor");
        return mount_id(fd, "", AT_EMPTY_PATH);
    }
    // The xattr helper has already dropped host credentials and uses a pinned cwd
    // set by nsenter; it needs no parent procfs permissions.
    if (argc == 2 && strcmp(argv[1], "cwd-mount-id") == 0)
        return mount_id(AT_FDCWD, ".", 0);
    if (argc == 5 && strcmp(argv[1], "statmount") == 0) {
        struct mount_request request = {
            .size = sizeof(request),
            .mount_id = number(argv[3]),
            .mask = number(argv[4]),
            .namespace_id = number(argv[2]),
        };
        uint64_t buffer[512] = {0};
        if (syscall(SYS_statmount, &request, buffer, sizeof(buffer), 0U) < 0)
            return failure("statmount");
        uint32_t size;
        memcpy(&size, buffer, sizeof(size));
        if (size < 512 || size > sizeof(buffer)) {
            fputs("invalid statmount response length\n", stderr);
            return 1;
        }
        return fwrite(buffer, size, 1, stdout) == 1 && fflush(stdout) == 0 ? 0 : 1;
    }
    fputs("invalid mount inspector command\n", stderr);
    return 2;
}
