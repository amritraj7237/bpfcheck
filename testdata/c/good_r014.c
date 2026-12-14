#include "fixture.h"

__attribute__((noinline)) int accept_scalar(unsigned int value)
{
    return value & 1;
}

PROGRAM(good_r014, "socket",
    "r1 = 0\n"
    "call accept_scalar\n"
    "exit"
)
