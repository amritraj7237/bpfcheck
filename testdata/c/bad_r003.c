#include "fixture.h"

PROGRAM(bad_r003, "socket",
    "r0 = 0\n"
    "*(u64 *)(r10 - 4) = r0\n"
    "exit"
)
