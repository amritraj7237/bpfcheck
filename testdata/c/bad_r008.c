#include "fixture.h"

PROGRAM(bad_r008, "socket",
    "r2 = r10\n"
    "r2 += r10\n"
    "r0 = 0\n"
    "exit"
)
