#include "fixture.h"

PROGRAM(atomic_stack, "socket",
    "r1 = 0\n"
    "*(u64 *)(r10 - 8) = r1\n"
    "r1 = 1\n"
    "lock *(u64 *)(r10 - 8) += r1\n"
    "r0 = 0\nexit"
)
