#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/statvfs.h>
#include <unistd.h>

static int memory(void)
{
    const size_t size = 448U * 1024 * 1024;
    volatile unsigned char *pages = malloc(size);
    if (!pages)
        return 2;
    for (size_t i = 0; i < size; i += 4096)
        pages[i] = 1;
    free((void *)pages);
    return 0;
}

static int fill(int fd, uint64_t bytes)
{
    static const char block[65536];
    for (uint64_t written = 0; written < bytes;) {
        size_t batch = bytes - written < sizeof(block) ? bytes - written : sizeof(block);
        ssize_t n = write(fd, block, batch);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            return n < 0 ? errno : EIO;
        written += (size_t)n;
        if (written % (8 * 1024 * 1024) == 0 && fdatasync(fd))
            return errno;
    }
    return fdatasync(fd) ? errno : 0;
}

static int disk(void)
{
    struct statvfs geometry;
    const uint64_t gib = UINT64_C(1) << 30;
    const char *file = "obsr-qa-disk-ballast";
    int fd = open(file, O_CREAT | O_EXCL | O_WRONLY, 0600);
    if (fd < 0 || fstatvfs(fd, &geometry) || geometry.f_frsize != 4096)
        return 2;
    uint64_t bytes = (uint64_t)geometry.f_blocks * geometry.f_frsize;
    int err = fill(fd, gib + gib / 2);
    int result = 2;
    if (bytes == gib && err == ENOSPC && fstatvfs(fd, &geometry) == 0 && geometry.f_bavail <= 16) {
        fprintf(stderr, "obsr-qa native D ENOSPC bytes=%" PRIu64 "\n", bytes);
        fprintf(stderr, "write %s: %s\n", file, strerror(err));
        fflush(stderr);
        // Keep the charged data in D while the executor samples disk usage.
        sleep(15);
        result = 28;
    } else if (bytes == 2 * gib && err == 0) {
        result = 0;
    } else {
        fprintf(stderr, "unexpected D geometry or write result: %" PRIu64 " bytes, error %d\n", bytes, err);
    }
    int close_error = close(fd);
    if (unlink(file) || close_error)
        return 2;
    return result;
}

int main(int argc, char **argv)
{
    if (argc == 2 && strcmp(argv[1], "memory") == 0)
        return memory();
    if (argc == 2 && strcmp(argv[1], "disk") == 0)
        return disk();
    return 2;
}
