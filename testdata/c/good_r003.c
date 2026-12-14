#include "fixture.h"

PROGRAM(good_r003, "socket",
    "r0 = 0\n"
    "*(u64 *)(r10 - 8) = r0\n"
    "exit"
)
