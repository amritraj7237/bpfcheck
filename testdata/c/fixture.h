#ifndef BPFCHECK_FIXTURE_H
#define BPFCHECK_FIXTURE_H

#define SEC(name) __attribute__((section(name), used))
#define PROGRAM(name, section_name, body) \
    __attribute__((naked)) SEC(section_name) int name(void) { __asm__ volatile(body); }

char bpf_license[] SEC("license") = "Dual BSD/GPL";

#endif
