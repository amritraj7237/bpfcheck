#include "fixture.h"

PROGRAM(good_r004, "socket",
    "r2 = 0\n"
    "*(u64 *)(r10 - 8) = r2\n"
    "r0 = *(u64 *)(r10 - 8)\n"
    "exit"
)
