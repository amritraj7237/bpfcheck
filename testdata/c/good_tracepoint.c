#include "fixture.h"

PROGRAM(good_tracepoint, "tracepoint/syscalls/sys_enter_openat",
    "r0 = *(u32 *)(r1 + 8)\n"
    "exit"
)
