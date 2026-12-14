#include "fixture.h"

#define UINT(name, number) int (*name)[number]
#define MAP(name, kind, entries, fields) \
    struct { UINT(type, kind); UINT(max_entries, entries); fields } name SEC(".maps")
#define KEY_VALUE UINT(key_size, 4); UINT(value_size, 4);

MAP(ring_events, 27, 4096, );
MAP(perf_events, 4, 4, KEY_VALUE);
MAP(redirect_devices, 14, 4, KEY_VALUE);
MAP(tail_programs, 3, 4, KEY_VALUE);
MAP(queue_values, 22, 4, UINT(value_size, 8););
MAP(array_values, 2, 4, KEY_VALUE);
MAP(packet_keys, 1, 4, UINT(key_size, 1); UINT(value_size, 4););

#define STR_INNER(value) #value
#define STR(value) STR_INNER(value)
#define CALL(id) "call " STR(id) "\n"
#define REG(num) "r" STR(num)
#define STACK(reg, offset) REG(reg) " = r10\n" REG(reg) " += " STR(offset) "\n"
#define MAP_REG(reg, name) REG(reg) " = " #name " ll\n"
#define FINISH "r0 = 0\nexit"
#define INITIALIZE "r0 = 0\n*(u64 *)(r10 - 8) = r0\n"

#define RESERVE MAP_REG(1, ring_events) "r2 = 8\nr3 = 0\n" CALL(131)
#define RELEASE(id) "if r0 == 0 goto 1f\nr1 = r0\nr2 = 0\n" CALL(id) "1:\n" FINISH

PROGRAM(good_ringbuf_reserve, "xdp", RESERVE RELEASE(133))
PROGRAM(bad_ringbuf_reserve, "xdp", RESERVE FINISH)
PROGRAM(good_ringbuf_submit, "xdp",
    RESERVE "if r0 == 0 goto 1f\nr1 = r0\nr2 = 0\n*(u64 *)(r1 + 0) = r2\n"
    CALL(132) "1:\n" FINISH)
PROGRAM(bad_ringbuf_submit, "xdp", RESERVE "r1 = r0\nr2 = 0\n" CALL(132) FINISH)
PROGRAM(good_ringbuf_discard, "xdp", RESERVE RELEASE(133))
PROGRAM(bad_ringbuf_discard, "xdp", "r1 = 0\nr2 = 0\n" CALL(133) FINISH)
PROGRAM(bad_ringbuf_use_after_discard, "xdp",
    RESERVE "if r0 == 0 goto 1f\nr6 = r0\nr1 = r0\nr2 = 0\n" CALL(133)
    "r0 = *(u64 *)(r6 + 0)\n1:\n" FINISH)
PROGRAM(good_ringbuf_spilled_alias, "xdp",
    RESERVE "*(u64 *)(r10 - 8) = r0\nif r0 == 0 goto 1f\n"
    "r1 = *(u64 *)(r10 - 8)\nr2 = 0\n" CALL(133) "1:\n" FINISH)

#define RING_OUTPUT(offset) INITIALIZE MAP_REG(1, ring_events) STACK(2, offset) "r3 = 8\nr4 = 0\n" CALL(130) FINISH
PROGRAM(good_ringbuf_output, "xdp", RING_OUTPUT(-8))
PROGRAM(bad_ringbuf_output, "xdp", RING_OUTPUT(-4))

#define PERF_OUTPUT(offset) INITIALIZE MAP_REG(2, perf_events) "r3 = 0\n" STACK(4, offset) "r5 = 8\n" CALL(25) FINISH
PROGRAM(good_perf_event_output, "xdp", PERF_OUTPUT(-8))
PROGRAM(bad_perf_event_output, "xdp", PERF_OUTPUT(-4))

// These load-only tests use a null source address and never attach the program.
#define PROBE_READ(id, offset) STACK(1, offset) "r2 = 8\nr3 = 0\n" CALL(id) FINISH
#define PROBE_CASES(name, id) \
    PROGRAM(good_##name, "kprobe/do_exit", PROBE_READ(id, -8)) \
    PROGRAM(bad_##name, "kprobe/do_exit", PROBE_READ(id, -4))
PROBE_CASES(probe_read_user, 112)
PROBE_CASES(probe_read_kernel, 113)
PROBE_CASES(probe_read_user_str, 114)
PROBE_CASES(probe_read_kernel_str, 115)

#define GET_COMM(offset) STACK(1, offset) "r2 = 8\n" CALL(16) FINISH
PROGRAM(good_get_current_comm, "kprobe/do_exit", GET_COMM(-8))
PROGRAM(bad_get_current_comm, "kprobe/do_exit", GET_COMM(-4))
PROGRAM(good_get_smp_processor_id, "socket", CALL(8) "exit")
PROGRAM(bad_get_smp_processor_id, "socket", CALL(8) "r0 = r1\nexit")
PROGRAM(good_get_prandom_u32, "socket", CALL(7) "exit")
PROGRAM(bad_get_prandom_u32, "socket", CALL(7) "r0 = r1\nexit")

#define TAIL(map) MAP_REG(2, map) "r3 = 0\n" CALL(12) FINISH
PROGRAM(good_tail_call, "socket", TAIL(tail_programs))
PROGRAM(bad_tail_call, "socket", TAIL(array_values))

#define PUSH(offset) INITIALIZE MAP_REG(1, queue_values) STACK(2, offset) "r3 = 0\n" CALL(87) FINISH
#define QUEUE_OUTPUT(id, offset) MAP_REG(1, queue_values) STACK(2, offset) CALL(id) FINISH
PROGRAM(good_map_push_elem, "socket", PUSH(-8))
PROGRAM(bad_map_push_elem, "socket", PUSH(-4))
PROGRAM(good_map_pop_elem, "socket", QUEUE_OUTPUT(88, -8))
PROGRAM(bad_map_pop_elem, "socket", QUEUE_OUTPUT(88, -4))
PROGRAM(good_map_peek_elem, "socket", QUEUE_OUTPUT(89, -8))
PROGRAM(bad_map_peek_elem, "socket", QUEUE_OUTPUT(89, -4))

#define REDIRECT "r1 = 1\nr2 = 0\n" CALL(23) "exit"
PROGRAM(good_redirect, "xdp", REDIRECT)
PROGRAM(bad_redirect, "socket", REDIRECT)
#define REDIRECT_MAP(map) MAP_REG(1, map) "r2 = 0\nr3 = 0\n" CALL(51) "exit"
PROGRAM(good_redirect_map, "xdp", REDIRECT_MAP(redirect_devices))
PROGRAM(bad_redirect_map, "xdp", REDIRECT_MAP(array_values))

#define LOAD_BYTES(offset) "r2 = 0\n" STACK(3, offset) "r4 = 8\n" CALL(26) FINISH
PROGRAM(good_skb_load_bytes, "socket", LOAD_BYTES(-8))
PROGRAM(bad_skb_load_bytes, "socket", LOAD_BYTES(-4))

#define VARIABLE_COMM(offset) INITIALIZE CALL(7) "r2 = r0\nr2 &= 7\nr2 += 1\n" STACK(1, offset) CALL(16) FINISH
PROGRAM(good_variable_comm, "kprobe/do_exit", VARIABLE_COMM(-8))
PROGRAM(bad_variable_comm, "kprobe/do_exit", VARIABLE_COMM(-4))

PROGRAM(good_packet_map_key, "xdp",
    "r2 = *(u32 *)(r1 + 0)\n"
    "r4 = *(u32 *)(r1 + 4)\n"
    "r3 = r2\nr3 += 1\nif r3 > r4 goto 1f\n"
    MAP_REG(1, packet_keys) CALL(1) "1:\n" FINISH)

PROGRAM(good_ns_pid, "tracepoint/sched/sched_switch",
    "r1 = 0\nr2 = 0\n" STACK(3, -8) "r4 = 8\n" CALL(120) FINISH)
