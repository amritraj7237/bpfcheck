#include "fixture.h"

PROGRAM(bad_r012, "socket",
    "*(u64 *)(r10 - 8) = r1\n"
    "r0 = *(u32 *)(r10 - 8)\n"
    "exit"
)
