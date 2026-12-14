#include "map.h"

PROGRAM(good_map_update, "socket",
    "r1 = 0\n"
    "*(u32 *)(r10 - 4) = r1\n"
    "*(u64 *)(r10 - 16) = r1\n"
    "r2 = r10\n"
    "r2 += -4\n"
    "r3 = r10\n"
    "r3 += -16\n"
    "r1 = counts ll\n"
    "r4 = 0\n"
    "call 2\n"
    "r0 = 0\n"
    "exit"
)
