#include "fixture.h"

PROGRAM(bad_r004, "socket",
    "r0 = *(u64 *)(r10 - 8)\n"
    "exit"
)
