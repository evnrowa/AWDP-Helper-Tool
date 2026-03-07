#include <malloc.h>
#include <stdio.h>
#include <stdlib.h>

void *heap_list[4];
size_t heap_sizes[4];

static int next_slot(void) {
    int i;
    for (i = 0; i < 4 && heap_list[i]; ++i) {
        ;
    }
    return i;
}

static char *read_line_heap(void) {
    char *base = malloc(8);
    char *cur = base;
    size_t cap;

    if (!base) {
        exit(1);
    }
    cap = malloc_usable_size(base);
    while (1) {
        int ch = getc(stdin);
        if (ch == EOF) {
            exit(1);
        }
        if (ch == '\n') {
            break;
        }
        if (cap <= (size_t)(cur - base)) {
            size_t used = (size_t)(cur - base);
            char *next = realloc(base, cap * 2);
            if (!next) {
                exit(1);
            }
            base = next;
            cur = next + used;
            cap = malloc_usable_size(next);
        }
        *cur++ = (char)ch;
    }
    *cur = '\0';
    return base;
}

static void seed_registry(void) {
    int i = next_slot();
    if (i < 4) {
        heap_sizes[i] = 0x10;
        heap_list[i] = malloc(heap_sizes[i]);
    }
}

static void create(void) {
    int i = next_slot();
    if (i < 4) {
        heap_list[i] = read_line_heap();
        heap_sizes[i] = 0x20;
    }
}

int main(void) {
    setbuf(stdout, NULL);
    seed_registry();
    create();
    return 0;
}
