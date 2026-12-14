#include "fixture.h"

PROGRAM(packet_length32, "xdp",
    "r2 = *(u32 *)(r1 + 0)\n"
    "r3 = *(u32 *)(r1 + 4)\n"
    "w3 -= w2\n"
    "r0 = 2\n"
    "exit"
)
