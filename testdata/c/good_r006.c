#include "map.h"

PROGRAM(good_r006, "socket",
    "r1 = 0\n"
    "*(u32 *)(r10 - 4) = r1\n"
    "r2 = r10\n"
    "r2 += -4\n"
    "r1 = counts ll\n"
    "call 1\n"
    "if r0 == 0 goto 1f\n"
    "r0 = *(u32 *)(r0 + 4)\n"
    "1: exit"
)
