#include "fixture.h"

PROGRAM(good_bounded_loop, "socket",
    "r0 = 0\n"
    "r6 = 0\n"
    "1: r6 += 1\n"
    "if r6 < 4 goto 1b\n"
    "exit"
)
