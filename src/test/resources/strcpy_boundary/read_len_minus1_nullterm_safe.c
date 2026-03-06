#include <string.h>
#include <unistd.h>

__attribute__((noinline))
void safe_case(void) {
    char dst[16];
    char src[17];
    read(0, src, 15);
    src[15] = '\0';
    strcpy(dst, src);
}

int main(void) {
    safe_case();
    return 0;
}
