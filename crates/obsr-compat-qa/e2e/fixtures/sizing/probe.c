#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static int memory(void)
{
    const size_t size = 448U * 1024 * 1024;
    volatile unsigned char *pages = malloc(size);
    if (!pages)
        return 2;
    for (size_t i = 0; i < size; i += 4096)
        pages[i] = 1;
    sleep(3);
    free((void *)pages);
    return 0;
}

static int race(const char *name)
{
    const struct timespec delay = {.tv_nsec = 10000000};
    int parallel = getenv("SIZING_PARALLEL") != NULL;
    if (parallel) {
        int ready = open(name, O_CREAT | O_EXCL | O_WRONLY, 0600);
        if (ready < 0 || close(ready) != 0)
            return 2;
        const char *other = strcmp(name, "one") == 0 ? "two" : "one";
        for (int i = 0; access(other, F_OK) != 0; i++) {
            if (i == 1000)
                return 2;
            nanosleep(&delay, NULL);
        }
    }
    int fd = open("shared.output", O_CREAT | O_EXCL | O_WRONLY, 0600);
    if (fd < 0) {
        fprintf(stderr, "cannot create regular file shared.output: %s\n", strerror(errno));
        return 1;
    }
    if (close(fd) != 0)
        return 2;
    return parallel ? 0 : (unlink("shared.output") != 0);
}

int main(int argc, char **argv)
{
    if (argc == 2 && strcmp(argv[1], "memory") == 0)
        return memory();
    if (argc == 3 && strcmp(argv[1], "race") == 0)
        return race(argv[2]);
    return 2;
}
