#include <stdio.h>
#include <obsr.h>

int main(void)
{
    return printf("built=%s runtime=%s\n", OBSR_VERSION, obsr_version()) < 0;
}
