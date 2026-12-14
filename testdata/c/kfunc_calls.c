#include "fixture.h"

struct task_struct {};
extern struct task_struct *bpf_task_from_pid(int pid) SEC(".ksyms");
extern struct task_struct *bpf_task_acquire(struct task_struct *task) SEC(".ksyms");
extern void bpf_task_release(struct task_struct *task) SEC(".ksyms");

SEC("xdp") int good_task_lookup(void *ctx)
{
    struct task_struct *task = bpf_task_from_pid(0);
    if (task)
        bpf_task_release(task);
    return 0;
}

SEC("xdp") int good_task_acquire(void *ctx)
{
    struct task_struct *task = bpf_task_from_pid(0);
    if (!task)
        return 0;
    struct task_struct *own = bpf_task_acquire(task);
    if (own)
        bpf_task_release(own);
    bpf_task_release(task);
    return 0;
}

SEC("xdp") int bad_task_reference_leak(void *ctx)
{
    bpf_task_from_pid(0);
    return 0;
}
