#include "fixture.h"

PROGRAM(good_r010, "socket",
    "r2 = 0\n"
    "if r2 == 0 goto 1f\n"
    "r2 = 1\n"
    "1: r0 = r2\n"
    "exit"
)
