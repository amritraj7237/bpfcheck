#include "fixture.h"

static long (*loop)(unsigned int, void *, void *, unsigned long long) = (void *)181;
static long (*for_each)(void *, void *, void *, unsigned long long) = (void *)164;
static long (*drain)(void *, void *, void *, unsigned long long) = (void *)209;
static void *(*lookup)(void *, const void *) = (void *)1;
static long (*timer_callback)(void *, void *) = (void *)170;
static void *(*current_task)(void) = (void *)158;
static long (*find_vma)(void *, unsigned long long, void *, void *, unsigned long long) = (void *)180;

struct {
    int (*type)[2];
    int (*max_entries)[2];
    unsigned int *key;
    unsigned int *value;
} callbacks_array SEC(".maps");

struct {
    int (*type)[31];
    int (*max_entries)[4096];
} callbacks_ring SEC(".maps");

struct bpf_timer {
    unsigned long long opaque[2];
};

struct timer_value {
    struct bpf_timer timer;
};

struct {
    int (*type)[2];
    int (*max_entries)[1];
    unsigned int *key;
    struct timer_value *value;
} callback_timers SEC(".maps");

static __attribute__((noinline)) long continue_loop(unsigned int index, void *ctx)
{
    return index != 0;
}

static __attribute__((noinline)) long invalid_return(unsigned int index, void *ctx)
{
    return 2;
}

static __attribute__((noinline)) long on_element(void *map, unsigned int *key, unsigned int *value, void *ctx)
{
    *value = *key;
    return 0;
}

static __attribute__((noinline)) long on_sample(void *sample, void *ctx)
{
    return 0;
}

static __attribute__((noinline)) long on_timer(void *map, void *key, void *value)
{
    return 0;
}

static __attribute__((noinline)) long on_vma(void *task, void *vma, void *ctx)
{
    return 0;
}

SEC("xdp") int good_callback_loop(void *ctx)
{
    loop(2, continue_loop, 0, 0);
    return 2;
}

SEC("xdp") int bad_callback_return(void *ctx)
{
    loop(2, invalid_return, 0, 0);
    return 2;
}

SEC("xdp") int good_callback_map(void *ctx)
{
    for_each(&callbacks_array, on_element, 0, 0);
    return 2;
}

SEC("xdp") int good_callback_ring(void *ctx)
{
    drain(&callbacks_ring, on_sample, 0, 0);
    return 2;
}

SEC("xdp") int good_callback_timer(void *ctx)
{
    unsigned int key = 0;
    struct timer_value *value = lookup(&callback_timers, &key);
    if (value)
        timer_callback(&value->timer, on_timer);
    return 2;
}

SEC("kprobe/do_exit") int good_callback_vma(void *ctx)
{
    find_vma(current_task(), 0, on_vma, 0, 0);
    return 0;
}
