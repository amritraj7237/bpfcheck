#include "fixture.h"

PROGRAM(good_gte32, "socket",
    "w2 = 1\n"
    "if w2 >= 1 goto 1f\n"
    "w0 = 1\n"
    "exit\n"
    "1: w0 = 0\n"
    "exit"
)
