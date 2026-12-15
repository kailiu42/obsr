#include <stdio.h>
#include <obsr.h>

int main(void) {
    printf("compiled=%d runtime=%d\n", OBSR_COMPILED, obsr_runtime());
    return 0;
}
