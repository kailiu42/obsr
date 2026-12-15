#include <obsr.h>
#include <stdio.h>

int main(void)
{
    printf("compiled=%s runtime=%s\n", OBSR_COMPILED_VERSION, obsr_runtime_version());
    return 0;
}
