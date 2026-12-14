#include "fixture.h"

PROGRAM(bad_unbounded_loop, "socket",
    "r0 = 0\n"
    "r2 = 0\n"
    "1: if r2 == 0 goto 1b\n"
    "exit"
)
