#include "fixture.h"

PROGRAM(good_pid, "kprobe/demo",
    "call 14\n"
    "r0 = 0\n"
    "exit"
)
