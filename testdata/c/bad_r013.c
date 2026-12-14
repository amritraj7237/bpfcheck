#include "fixture.h"

__attribute__((naked, used)) static int consume_stack(void)
{
    __asm__ volatile(
        "r0 = 0\n"
        "*(u64 *)(r10 - 264) = r0\n"
        "exit"
    );
}

PROGRAM(bad_r013, "socket",
    "r2 = 0\n"
    "*(u64 *)(r10 - 256) = r2\n"
    "call consume_stack\n"
    "exit"
)
