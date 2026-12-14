#include "fixture.h"

PROGRAM(packet_length, "xdp",
    "r2 = *(u32 *)(r1 + 0)\n"
    "r3 = *(u32 *)(r1 + 4)\n"
    "r3 -= r2\n"
    "r0 = 2\n"
    "exit"
)
