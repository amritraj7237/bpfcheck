#include "fixture.h"

PROGRAM(good_trace, "socket",
    "r1 = 0\n"
    "*(u64 *)(r10 - 8) = r1\n"
    "r1 = r10\n"
    "r1 += -8\n"
    "r2 = 8\n"
    "call 6\n"
    "r0 = 0\n"
    "exit"
)
