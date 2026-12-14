#include "fixture.h"

__attribute__((noinline)) int expect_scalar(unsigned int value)
{
    return value & 1;
}

PROGRAM(bad_r014, "socket",
    "call expect_scalar\n"
    "exit"
)
