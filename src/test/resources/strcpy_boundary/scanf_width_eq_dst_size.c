#include <stdio.h>
#include <string.h>

__attribute__((noinline))
void obn_case(void) {
    char dst[16];
    char src[32];
    if (scanf("%16s", src) != 1) {
        return;
    }
    strcpy(dst, src);
}

int main(void) {
    obn_case();
    return 0;
}
