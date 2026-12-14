#include "map.h"

PROGRAM(bad_r005, "socket",
    "r1 = 0\n"
    "*(u32 *)(r10 - 4) = r1\n"
    "r2 = r10\n"
    "r2 += -4\n"
    "r1 = counts ll\n"
    "call 1\n"
    "r0 = *(u64 *)(r0 + 0)\n"
    "exit"
)
