#include "../c/map.h"

static void *(*const lookup)(void *, const void *) = (void *)1;

SEC("socket") int unchecked_lookup(void *ctx) {
    unsigned int key = 0;
    volatile unsigned long long *value = lookup(&counts, &key);
    return *value;
}
