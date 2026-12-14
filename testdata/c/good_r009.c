#include "fixture.h"

PROGRAM(good_r009, "xdp",
    "r0 = 2\n"
    "r2 = *(u32 *)(r1 + 0)\n"
    "r3 = *(u32 *)(r1 + 4)\n"
    "r4 = r2\n"
    "r4 += 1\n"
    "if r4 > r3 goto 1f\n"
    "r5 = *(u8 *)(r2 + 0)\n"
    "1: exit"
)
