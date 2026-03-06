#include <string.h>
#include <unistd.h>

__attribute__((noinline))
void edge_case(void) {
    char dst[1];
    char src[1];
    size_t size = 0;
    src[0] = '\0';
    read(0, src, size);
    strcpy(dst, src);
}

int main(void) {
    edge_case();
    return 0;
}
