#include <string.h>
#include <unistd.h>

__attribute__((noinline))
void vuln(void) {
    char dst[16];
    char src[17];
    memset(src, 0, sizeof(src));
    read(0, src, 16);
    strcpy(dst, src);
}

int main(void) {
    vuln();
    return 0;
}
