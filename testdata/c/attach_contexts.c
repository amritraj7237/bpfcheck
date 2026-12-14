#include "fixture.h"

PROGRAM(good_fentry_size, "fentry/vfs_read",
    "r2 = *(u64 *)(r1 + 16)\n"
    "r0 = 0\nexit")
PROGRAM(bad_fentry_return, "fentry/vfs_read", "r0 = 1\nexit")
PROGRAM(good_fexit_return, "fexit/vfs_read",
    "r2 = *(u64 *)(r1 + 32)\n"
    "r0 = 0\nexit")

PROGRAM(good_perf_context, "perf_event", "r2 = *(u64 *)(r1 + 168)\nr0 = 0\nexit")
PROGRAM(bad_perf_context, "perf_event", "r2 = *(u64 *)(r1 + 184)\nr0 = 0\nexit")

PROGRAM(good_sk_lookup, "sk_lookup/", "r2 = *(u32 *)(r1 + 8)\nr0 = 1\nexit")
PROGRAM(bad_sk_lookup_return, "sk_lookup/", "r0 = 2\nexit")
