#include <stdio.h>
#include <string.h>

__attribute__((noinline))
void potential_case(void) {
    char dst[16];
    char src[32];
    if (fgets(src, 17, stdin) == 0) {
        return;
    }
    strcpy(dst, src);
}

int main(void) {
    potential_case();
    return 0;
}
