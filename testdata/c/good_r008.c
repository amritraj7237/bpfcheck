#include "fixture.h"

PROGRAM(good_r008, "socket",
    "r2 = r10\n"
    "r2 += -8\n"
    "r0 = 0\n"
    "*(u64 *)(r2 + 0) = r0\n"
    "exit"
)
