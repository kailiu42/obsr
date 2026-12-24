// SPDX-License-Identifier: GPL-2.0-or-later
// Mount UAPI bridge and namespaced file-capability preflight.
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
#include <sys/xattr.h>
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

static int get_mount_id(int fd, uint64_t *id)
{
    struct statx result;
    if (statx(fd, "", AT_EMPTY_PATH, STATX_MNT_ID_UNIQUE, &result) < 0)
        return failure("statx");
    if ((result.stx_mask & STATX_MNT_ID_UNIQUE) == 0) {
        fputs("kernel lacks unique mount IDs\n", stderr);
        return 1;
    }
    *id = result.stx_mnt_id;
    return 0;
}

static int bounded_idmap(const char *path)
{
    FILE *map = fopen(path, "re");
    if (map == NULL)
        return 0;
    uint32_t inside, outside, count;
    char extra;
    int fields = fscanf(map, "%" SCNu32 " %" SCNu32 " %" SCNu32 " %c",
                        &inside, &outside, &count, &extra);
    int complete = feof(map) && !ferror(map);
    fclose(map);
    return complete && fields == 3 && inside == 0 && outside != 0 &&
           count > 399 && count <= UINT32_MAX - outside;
}

static int probe_xattr(uint64_t expected_id)
{
    if (!bounded_idmap("/proc/self/uid_map") || !bounded_idmap("/proc/self/gid_map")) {
        fputs("xattr probe requires bounded non-host UID/GID maps\n", stderr);
        return 2;
    }
    int dir = open(".", O_PATH | O_DIRECTORY | O_CLOEXEC);
    if (dir < 0)
        return failure("open xattr probe directory");
    uint64_t mount_id;
    int result = get_mount_id(dir, &mount_id);
    if (result != 0)
        return result;
    if (mount_id != expected_id) {
        fputs("xattr probe is on a different work mount\n", stderr);
        return 1;
    }
    int fd = openat(dir, ".", O_TMPFILE | O_EXCL | O_RDWR | O_CLOEXEC, 0600);
    if (fd < 0)
        return failure("open unnamed xattr probe file");
    // Little-endian revision 2, one permitted bit, and no effective bit. The
    // inode is never executable or linkable and disappears when the probe exits.
    const uint8_t capability[20] = {0, 0, 0, 2, 1};
    if (fsetxattr(fd, "security.capability", capability, sizeof(capability), XATTR_CREATE) < 0)
        return failure("set namespaced capability");
    uint8_t observed[24];
    ssize_t size = fgetxattr(fd, "security.capability", observed, sizeof(observed));
    if (size < 0)
        return failure("read namespaced capability");
    // Linux presents revision 3 as revision 2 to the capability's namespace.
    if (size != (ssize_t)sizeof(capability) ||
        memcmp(observed, capability, sizeof(capability)) != 0) {
        fputs("namespaced xattr mismatch\n", stderr);
        return 1;
    }
    return 0;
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
        uint64_t id;
        int result = get_mount_id(fd, &id);
        return result == 0 ? send_id(id) : result;
    }
    // This operation uses only the cwd pinned by nsenter and refuses host credentials.
    if (argc == 3 && strcmp(argv[1], "probe-xattr") == 0)
        return probe_xattr(number(argv[2]));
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
