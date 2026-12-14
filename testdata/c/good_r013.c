#include "fixture.h"

__attribute__((naked, used)) static int read_caller(void)
{
    __asm__ volatile(
        "r2 = 1\n"
        "*(u64 *)(r10 - 256) = r2\n"
        "r0 = *(u64 *)(r1 + 0)\n"
        "exit"
    );
}

PROGRAM(good_r013, "socket",
    "r2 = 0\n"
    "*(u64 *)(r10 - 256) = r2\n"
    "r1 = r10\n"
    "r1 += -256\n"
    "call read_caller\n"
    "exit"
)
