#include <string.h>
#include <unistd.h>

__attribute__((noinline))
void safe_case(void) {
    char dst[17];
    char src[17];
    memset(src, 0, sizeof(src));
    read(0, src, 16);
    strcpy(dst, src);
}

int main(void) {
    safe_case();
    return 0;
}
