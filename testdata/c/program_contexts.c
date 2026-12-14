#include "fixture.h"

PROGRAM(good_tc_context, "tc",
    "r0 = 0\n"
    "r2 = *(u32 *)(r1 + 0)\n"
    "*(u32 *)(r1 + 8) = r0\n"
    "exit")
PROGRAM(bad_tc_context, "tc", "r0 = *(u32 *)(r1 + 96)\nexit")
PROGRAM(good_tc_return, "tc", "r0 = -1\nexit")
PROGRAM(bad_tc_return, "tc", "exit")

PROGRAM(good_cgroup_context, "cgroup_skb/ingress",
    "r0 = 1\n"
    "r2 = *(u32 *)(r1 + 0)\n"
    "r3 = *(u32 *)(r1 + 76)\n"
    "r4 = *(u32 *)(r1 + 80)\n"
    "r5 = r3\n"
    "r5 += 1\n"
    "if r5 > r4 goto 1f\n"
    "r2 = *(u8 *)(r3 + 0)\n"
    "1: exit")
PROGRAM(bad_cgroup_context, "cgroup_skb/ingress", "r2 = *(u32 *)(r1 + 72)\nr0 = 1\nexit")
PROGRAM(good_cgroup_ingress_return, "cgroup_skb/ingress", "r0 = 1\nexit")
PROGRAM(bad_cgroup_ingress_return, "cgroup_skb/ingress", "r0 = 2\nexit")
PROGRAM(good_cgroup_egress_return, "cgroup_skb/egress", "r0 = 3\nexit")
PROGRAM(bad_cgroup_egress_return, "cgroup_skb/egress", "r0 = 4\nexit")

PROGRAM(good_raw_context, "raw_tracepoint/sched_switch", "r2 = *(u64 *)(r1 + 8)\nr0 = 0\nexit")
PROGRAM(bad_raw_context, "raw_tracepoint/sched_switch", "r0 = *(u64 *)(r1 + 96)\nexit")
PROGRAM(good_raw_return, "raw_tracepoint/sched_switch", "r0 = 2\nexit")
PROGRAM(bad_raw_return, "raw_tracepoint/sched_switch", "exit")
