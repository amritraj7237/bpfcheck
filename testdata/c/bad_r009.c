#include "fixture.h"

PROGRAM(bad_r009, "xdp",
    "r2 = *(u32 *)(r1 + 0)\n"
    "r0 = *(u8 *)(r2 + 0)\n"
    "r0 = 2\n"
    "exit"
)
