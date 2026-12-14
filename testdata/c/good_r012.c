#include "fixture.h"

PROGRAM(good_r012, "socket",
    "*(u64 *)(r10 - 8) = r1\n"
    "r2 = *(u64 *)(r10 - 8)\n"
    "r0 = 0\n"
    "exit"
)
