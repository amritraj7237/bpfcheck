# Differential gaps

Full host and guest results from the [GitHub Actions run](https://github.com/amritraj7237/bpfcheck/actions/runs/49263061376).

Groups are ordered by the number of distinct cases with that first reported blocker. A later blocker can still appear after the first one is fixed.
The two unpaired-result columns can overlap. A dash in the section column means that the report contained no section name.

| Linux | Corpus | Total | Checker unsupported | Kernel unavailable | False accepts | False rejects |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| 7.0.0-1020-azure | cilium/ebpf | 207 | 160 | 121 | 0 | 0 |
| 7.0.0-1020-azure | golden | 93 | 0 | 0 | 0 | 1 |
| 7.0.0-1020-azure | libbpf-bootstrap | 29 | 14 | 5 | 0 | 1 |
| 7.0.0-1020-azure | synthetic | 144 | 0 | 0 | 0 | 0 |
| 5.15.221 | cilium/ebpf | 207 | 160 | 122 | 0 | 0 |
| 5.15.221 | golden | 93 | 3 | 3 | 0 | 1 |
| 5.15.221 | libbpf-bootstrap | 29 | 14 | 3 | 0 | 1 |
| 5.15.221 | synthetic | 144 | 0 | 0 | 0 | 0 |
| 6.1.194 | cilium/ebpf | 207 | 160 | 121 | 0 | 0 |
| 6.1.194 | golden | 93 | 3 | 3 | 0 | 1 |
| 6.1.194 | libbpf-bootstrap | 29 | 14 | 3 | 0 | 1 |
| 6.1.194 | synthetic | 144 | 0 | 0 | 0 | 0 |
| 6.8.10 | cilium/ebpf | 207 | 160 | 121 | 0 | 0 |
| 6.8.10 | golden | 93 | 0 | 0 | 0 | 1 |
| 6.8.10 | libbpf-bootstrap | 29 | 14 | 3 | 0 | 1 |
| 6.8.10 | synthetic | 144 | 0 | 0 | 0 | 0 |

## Checker unsupported

| First reported blocker | Distinct cases by corpus |
| --- | --- |
| Big-endian object with a little-endian target | cilium/ebpf 91 |
| Unmodeled helper FnGetCurrentTask | cilium/ebpf 30, libbpf-bootstrap 4 |
| Object or symbol without a loadable program entry point | cilium/ebpf 16 |
| Unmodeled Tracing program type | cilium/ebpf 5, libbpf-bootstrap 3 |
| Unresolved or unmodeled kfunc | cilium/ebpf 4, golden 3 |
| ELF loader could not construct a program | cilium/ebpf 4, libbpf-bootstrap 1 |
| Unresolved map relocation | cilium/ebpf 1, libbpf-bootstrap 2 |
| Unresolved subprogram relocation | cilium/ebpf 3 |
| Unmodeled PerfEvent program type | libbpf-bootstrap 2 |
| Function pointer, callback or indirect call | cilium/ebpf 1 |
| Unmodeled Extension program type | cilium/ebpf 1 |
| Unmodeled LSM program type | libbpf-bootstrap 1 |
| Unmodeled SkLookup program type | cilium/ebpf 1 |
| Unmodeled StructOps program type | cilium/ebpf 1 |
| Unmodeled helper BuiltinFunc(195896080) | cilium/ebpf 1 |
| Unmodeled helper FnGetNsCurrentPidTgid | libbpf-bootstrap 1 |
| Unmodeled memory mode AtomicMode | cilium/ebpf 1 |

### Big-endian object with a little-endian target

| Corpus | Object and program | Section | Kernel | Diagnostic |
| --- | --- | --- | --- | --- |
| cilium/ebpf | `btf_map_init-eb.elf:tail_1` | `socket/tail` | All measured kernels | `only little-endian BPF objects are modeled` |
| cilium/ebpf | `btf_map_init-eb.elf:tail_main` | `socket/main` | All measured kernels | `only little-endian BPF objects are modeled` |
| cilium/ebpf | `constants-eb.elf:freeze_rodata` | `sk_lookup/` | All measured kernels | `only little-endian BPF objects are modeled` |
| cilium/ebpf | `errors-eb.elf:poisoned_double` | — | All measured kernels | `CO-RE relocation: can't relocate BigEndian against LittleEndian` |
| cilium/ebpf | `errors-eb.elf:poisoned_kfunc` | `socket` | All measured kernels | `only little-endian BPF objects are modeled` |
| cilium/ebpf | `errors-eb.elf:poisoned_single` | — | All measured kernels | `CO-RE relocation: can't relocate BigEndian against LittleEndian` |
| cilium/ebpf | `fentry_fexit-eb.elf:target` | `tc` | All measured kernels | `only little-endian BPF objects are modeled` |
| cilium/ebpf | `fentry_fexit-eb.elf:trace_on_entry` | `fentry/target` | All measured kernels | `only little-endian BPF objects are modeled` |
| cilium/ebpf | `fentry_fexit-eb.elf:trace_on_exit` | `fexit/target` | All measured kernels | `only little-endian BPF objects are modeled` |
| cilium/ebpf | `freplace-eb.elf:replacement` | `freplace/subprog` | All measured kernels | `only little-endian BPF objects are modeled` |
| cilium/ebpf | `freplace-eb.elf:sched_process_exec` | `raw_tracepoint/sched_process_exec` | All measured kernels | `only little-endian BPF objects are modeled` |
| cilium/ebpf | `fwd_decl-eb.elf:call_fwd` | `socket` | All measured kernels | `only little-endian BPF objects are modeled` |
| cilium/ebpf | `invalid-kfunc-eb.elf:call_kfunc` | `tc` | All measured kernels | `only little-endian BPF objects are modeled` |
| cilium/ebpf | `kconfig-eb.elf:kconfig` | `socket` | All measured kernels | `only little-endian BPF objects are modeled` |
| cilium/ebpf | `kfunc-eb.elf:benchmark` | `fentry/bpf_fentry_test2` | All measured kernels | `only little-endian BPF objects are modeled` |
| cilium/ebpf | `kfunc-eb.elf:call_kfunc` | `tc` | All measured kernels | `only little-endian BPF objects are modeled` |
| cilium/ebpf | `kfunc-eb.elf:call_weak_kfunc` | `tp_btf/task_newtask` | All measured kernels | `only little-endian BPF objects are modeled` |
| cilium/ebpf | `kfunc-eb.elf:weak_kfunc_missing` | `tp_btf/task_newtask` | All measured kernels | `only little-endian BPF objects are modeled` |
| cilium/ebpf | `kfunc-kmod-eb.elf:call_kfunc` | `tc` | All measured kernels | `only little-endian BPF objects are modeled` |
| cilium/ebpf | `ksym-eb.elf:ksym_missing_test` | `socket` | All measured kernels | `only little-endian BPF objects are modeled` |
| cilium/ebpf | `ksym-eb.elf:ksym_test` | `socket` | All measured kernels | `only little-endian BPF objects are modeled` |
| cilium/ebpf | `loader-clang-14-eb.elf:anon_const` | `socket/4` | All measured kernels | `only little-endian BPF objects are modeled` |
| cilium/ebpf | `loader-clang-14-eb.elf:asm_relocation` | `socket/2` | All measured kernels | `only little-endian BPF objects are modeled` |
| cilium/ebpf | `loader-clang-14-eb.elf:data_sections` | `socket/3` | All measured kernels | `only little-endian BPF objects are modeled` |
| cilium/ebpf | `loader-clang-14-eb.elf:global_fn3` | `other` | All measured kernels | `only little-endian BPF objects are modeled` |
| cilium/ebpf | `loader-clang-14-eb.elf:no_relocation` | `socket` | All measured kernels | `only little-endian BPF objects are modeled` |
| cilium/ebpf | `loader-clang-14-eb.elf:static_fn` | `static` | All measured kernels | `only little-endian BPF objects are modeled` |
| cilium/ebpf | `loader-clang-14-eb.elf:xdp_prog` | `xdp` | All measured kernels | `only little-endian BPF objects are modeled` |
| cilium/ebpf | `loader-clang-17-eb.elf:anon_const` | `socket/4` | All measured kernels | `only little-endian BPF objects are modeled` |
| cilium/ebpf | `loader-clang-17-eb.elf:asm_relocation` | `socket/2` | All measured kernels | `only little-endian BPF objects are modeled` |
| cilium/ebpf | `loader-clang-17-eb.elf:data_sections` | `socket/3` | All measured kernels | `only little-endian BPF objects are modeled` |
| cilium/ebpf | `loader-clang-17-eb.elf:global_fn3` | `other` | All measured kernels | `only little-endian BPF objects are modeled` |
| cilium/ebpf | `loader-clang-17-eb.elf:no_relocation` | `socket` | All measured kernels | `only little-endian BPF objects are modeled` |
| cilium/ebpf | `loader-clang-17-eb.elf:static_fn` | `static` | All measured kernels | `only little-endian BPF objects are modeled` |
| cilium/ebpf | `loader-clang-17-eb.elf:xdp_prog` | `xdp` | All measured kernels | `only little-endian BPF objects are modeled` |
| cilium/ebpf | `loader-clang-22-eb.elf:anon_const` | `socket/4` | All measured kernels | `only little-endian BPF objects are modeled` |
| cilium/ebpf | `loader-clang-22-eb.elf:asm_relocation` | `socket/2` | All measured kernels | `only little-endian BPF objects are modeled` |
| cilium/ebpf | `loader-clang-22-eb.elf:data_sections` | `socket/3` | All measured kernels | `only little-endian BPF objects are modeled` |
| cilium/ebpf | `loader-clang-22-eb.elf:global_fn3` | `other` | All measured kernels | `only little-endian BPF objects are modeled` |
| cilium/ebpf | `loader-clang-22-eb.elf:no_relocation` | `socket` | All measured kernels | `only little-endian BPF objects are modeled` |
| cilium/ebpf | `loader-clang-22-eb.elf:static_fn` | `static` | All measured kernels | `only little-endian BPF objects are modeled` |
| cilium/ebpf | `loader-clang-22-eb.elf:xdp_prog` | `xdp` | All measured kernels | `only little-endian BPF objects are modeled` |
| cilium/ebpf | `loader_nobtf-eb.elf:anon_const` | `socket/4` | All measured kernels | `only little-endian BPF objects are modeled` |
| cilium/ebpf | `loader_nobtf-eb.elf:asm_relocation` | `socket/2` | All measured kernels | `only little-endian BPF objects are modeled` |
| cilium/ebpf | `loader_nobtf-eb.elf:data_sections` | `socket/3` | All measured kernels | `only little-endian BPF objects are modeled` |
| cilium/ebpf | `loader_nobtf-eb.elf:global_fn3` | `other` | All measured kernels | `only little-endian BPF objects are modeled` |
| cilium/ebpf | `loader_nobtf-eb.elf:no_relocation` | `socket` | All measured kernels | `only little-endian BPF objects are modeled` |
| cilium/ebpf | `loader_nobtf-eb.elf:static_fn` | `static` | All measured kernels | `only little-endian BPF objects are modeled` |
| cilium/ebpf | `loader_nobtf-eb.elf:xdp_prog` | `xdp` | All measured kernels | `only little-endian BPF objects are modeled` |
| cilium/ebpf | `manyprogs-eb.elf:kprobe_execve0` | — | All measured kernels | `CO-RE relocation: can't relocate BigEndian against LittleEndian` |
| cilium/ebpf | `manyprogs-eb.elf:kprobe_execve1` | — | All measured kernels | `CO-RE relocation: can't relocate BigEndian against LittleEndian` |
| cilium/ebpf | `manyprogs-eb.elf:kprobe_execve10` | — | All measured kernels | `CO-RE relocation: can't relocate BigEndian against LittleEndian` |
| cilium/ebpf | `manyprogs-eb.elf:kprobe_execve11` | — | All measured kernels | `CO-RE relocation: can't relocate BigEndian against LittleEndian` |
| cilium/ebpf | `manyprogs-eb.elf:kprobe_execve12` | — | All measured kernels | `CO-RE relocation: can't relocate BigEndian against LittleEndian` |
| cilium/ebpf | `manyprogs-eb.elf:kprobe_execve13` | — | All measured kernels | `CO-RE relocation: can't relocate BigEndian against LittleEndian` |
| cilium/ebpf | `manyprogs-eb.elf:kprobe_execve14` | — | All measured kernels | `CO-RE relocation: can't relocate BigEndian against LittleEndian` |
| cilium/ebpf | `manyprogs-eb.elf:kprobe_execve15` | — | All measured kernels | `CO-RE relocation: can't relocate BigEndian against LittleEndian` |
| cilium/ebpf | `manyprogs-eb.elf:kprobe_execve16` | — | All measured kernels | `CO-RE relocation: can't relocate BigEndian against LittleEndian` |
| cilium/ebpf | `manyprogs-eb.elf:kprobe_execve17` | — | All measured kernels | `CO-RE relocation: can't relocate BigEndian against LittleEndian` |
| cilium/ebpf | `manyprogs-eb.elf:kprobe_execve18` | — | All measured kernels | `CO-RE relocation: can't relocate BigEndian against LittleEndian` |
| cilium/ebpf | `manyprogs-eb.elf:kprobe_execve19` | — | All measured kernels | `CO-RE relocation: can't relocate BigEndian against LittleEndian` |
| cilium/ebpf | `manyprogs-eb.elf:kprobe_execve2` | — | All measured kernels | `CO-RE relocation: can't relocate BigEndian against LittleEndian` |
| cilium/ebpf | `manyprogs-eb.elf:kprobe_execve20` | — | All measured kernels | `CO-RE relocation: can't relocate BigEndian against LittleEndian` |
| cilium/ebpf | `manyprogs-eb.elf:kprobe_execve21` | — | All measured kernels | `CO-RE relocation: can't relocate BigEndian against LittleEndian` |
| cilium/ebpf | `manyprogs-eb.elf:kprobe_execve22` | — | All measured kernels | `CO-RE relocation: can't relocate BigEndian against LittleEndian` |
| cilium/ebpf | `manyprogs-eb.elf:kprobe_execve23` | — | All measured kernels | `CO-RE relocation: can't relocate BigEndian against LittleEndian` |
| cilium/ebpf | `manyprogs-eb.elf:kprobe_execve24` | — | All measured kernels | `CO-RE relocation: can't relocate BigEndian against LittleEndian` |
| cilium/ebpf | `manyprogs-eb.elf:kprobe_execve25` | — | All measured kernels | `CO-RE relocation: can't relocate BigEndian against LittleEndian` |
| cilium/ebpf | `manyprogs-eb.elf:kprobe_execve26` | — | All measured kernels | `CO-RE relocation: can't relocate BigEndian against LittleEndian` |
| cilium/ebpf | `manyprogs-eb.elf:kprobe_execve27` | — | All measured kernels | `CO-RE relocation: can't relocate BigEndian against LittleEndian` |
| cilium/ebpf | `manyprogs-eb.elf:kprobe_execve28` | — | All measured kernels | `CO-RE relocation: can't relocate BigEndian against LittleEndian` |
| cilium/ebpf | `manyprogs-eb.elf:kprobe_execve29` | — | All measured kernels | `CO-RE relocation: can't relocate BigEndian against LittleEndian` |
| cilium/ebpf | `manyprogs-eb.elf:kprobe_execve3` | — | All measured kernels | `CO-RE relocation: can't relocate BigEndian against LittleEndian` |
| cilium/ebpf | `manyprogs-eb.elf:kprobe_execve4` | — | All measured kernels | `CO-RE relocation: can't relocate BigEndian against LittleEndian` |
| cilium/ebpf | `manyprogs-eb.elf:kprobe_execve5` | — | All measured kernels | `CO-RE relocation: can't relocate BigEndian against LittleEndian` |
| cilium/ebpf | `manyprogs-eb.elf:kprobe_execve6` | — | All measured kernels | `CO-RE relocation: can't relocate BigEndian against LittleEndian` |
| cilium/ebpf | `manyprogs-eb.elf:kprobe_execve7` | — | All measured kernels | `CO-RE relocation: can't relocate BigEndian against LittleEndian` |
| cilium/ebpf | `manyprogs-eb.elf:kprobe_execve8` | — | All measured kernels | `CO-RE relocation: can't relocate BigEndian against LittleEndian` |
| cilium/ebpf | `manyprogs-eb.elf:kprobe_execve9` | — | All measured kernels | `CO-RE relocation: can't relocate BigEndian against LittleEndian` |
| cilium/ebpf | `raw_tracepoint-eb.elf:sched_process_exec` | `raw_tracepoint/sched_process_exec` | All measured kernels | `only little-endian BPF objects are modeled` |
| cilium/ebpf | `strings-eb.elf:filter` | `xdp` | All measured kernels | `only little-endian BPF objects are modeled` |
| cilium/ebpf | `struct_ops-eb.elf:test_1` | `struct_ops/test_1` | All measured kernels | `only little-endian BPF objects are modeled` |
| cilium/ebpf | `subprog_reloc-eb.elf:fp_relocation` | `xdp` | All measured kernels | `only little-endian BPF objects are modeled` |
| cilium/ebpf | `variables-eb.elf:add_atomic` | `socket` | All measured kernels | `only little-endian BPF objects are modeled` |
| cilium/ebpf | `variables-eb.elf:check_array` | `socket` | All measured kernels | `only little-endian BPF objects are modeled` |
| cilium/ebpf | `variables-eb.elf:check_struct` | `socket` | All measured kernels | `only little-endian BPF objects are modeled` |
| cilium/ebpf | `variables-eb.elf:check_struct_pad` | `socket` | All measured kernels | `only little-endian BPF objects are modeled` |
| cilium/ebpf | `variables-eb.elf:get_bss` | `socket` | All measured kernels | `only little-endian BPF objects are modeled` |
| cilium/ebpf | `variables-eb.elf:get_data` | `socket` | All measured kernels | `only little-endian BPF objects are modeled` |
| cilium/ebpf | `variables-eb.elf:get_rodata` | `socket` | All measured kernels | `only little-endian BPF objects are modeled` |
| cilium/ebpf | `variables-eb.elf:set_vars` | `socket` | All measured kernels | `only little-endian BPF objects are modeled` |

### Unmodeled helper FnGetCurrentTask

| Corpus | Object and program | Section | Kernel | Diagnostic |
| --- | --- | --- | --- | --- |
| cilium/ebpf | `manyprogs-el.elf:kprobe_execve0` | `kprobe/sys_execvea0` | All measured kernels | `helper FnGetCurrentTask is outside the modeled signatures` |
| cilium/ebpf | `manyprogs-el.elf:kprobe_execve1` | `kprobe/sys_execvea1` | All measured kernels | `helper FnGetCurrentTask is outside the modeled signatures` |
| cilium/ebpf | `manyprogs-el.elf:kprobe_execve10` | `kprobe/sys_execvea10` | All measured kernels | `helper FnGetCurrentTask is outside the modeled signatures` |
| cilium/ebpf | `manyprogs-el.elf:kprobe_execve11` | `kprobe/sys_execvea11` | All measured kernels | `helper FnGetCurrentTask is outside the modeled signatures` |
| cilium/ebpf | `manyprogs-el.elf:kprobe_execve12` | `kprobe/sys_execvea12` | All measured kernels | `helper FnGetCurrentTask is outside the modeled signatures` |
| cilium/ebpf | `manyprogs-el.elf:kprobe_execve13` | `kprobe/sys_execvea13` | All measured kernels | `helper FnGetCurrentTask is outside the modeled signatures` |
| cilium/ebpf | `manyprogs-el.elf:kprobe_execve14` | `kprobe/sys_execvea14` | All measured kernels | `helper FnGetCurrentTask is outside the modeled signatures` |
| cilium/ebpf | `manyprogs-el.elf:kprobe_execve15` | `kprobe/sys_execvea15` | All measured kernels | `helper FnGetCurrentTask is outside the modeled signatures` |
| cilium/ebpf | `manyprogs-el.elf:kprobe_execve16` | `kprobe/sys_execvea16` | All measured kernels | `helper FnGetCurrentTask is outside the modeled signatures` |
| cilium/ebpf | `manyprogs-el.elf:kprobe_execve17` | `kprobe/sys_execvea17` | All measured kernels | `helper FnGetCurrentTask is outside the modeled signatures` |
| cilium/ebpf | `manyprogs-el.elf:kprobe_execve18` | `kprobe/sys_execvea18` | All measured kernels | `helper FnGetCurrentTask is outside the modeled signatures` |
| cilium/ebpf | `manyprogs-el.elf:kprobe_execve19` | `kprobe/sys_execvea19` | All measured kernels | `helper FnGetCurrentTask is outside the modeled signatures` |
| cilium/ebpf | `manyprogs-el.elf:kprobe_execve2` | `kprobe/sys_execvea2` | All measured kernels | `helper FnGetCurrentTask is outside the modeled signatures` |
| cilium/ebpf | `manyprogs-el.elf:kprobe_execve20` | `kprobe/sys_execvea20` | All measured kernels | `helper FnGetCurrentTask is outside the modeled signatures` |
| cilium/ebpf | `manyprogs-el.elf:kprobe_execve21` | `kprobe/sys_execvea21` | All measured kernels | `helper FnGetCurrentTask is outside the modeled signatures` |
| cilium/ebpf | `manyprogs-el.elf:kprobe_execve22` | `kprobe/sys_execvea22` | All measured kernels | `helper FnGetCurrentTask is outside the modeled signatures` |
| cilium/ebpf | `manyprogs-el.elf:kprobe_execve23` | `kprobe/sys_execvea23` | All measured kernels | `helper FnGetCurrentTask is outside the modeled signatures` |
| cilium/ebpf | `manyprogs-el.elf:kprobe_execve24` | `kprobe/sys_execvea24` | All measured kernels | `helper FnGetCurrentTask is outside the modeled signatures` |
| cilium/ebpf | `manyprogs-el.elf:kprobe_execve25` | `kprobe/sys_execvea25` | All measured kernels | `helper FnGetCurrentTask is outside the modeled signatures` |
| cilium/ebpf | `manyprogs-el.elf:kprobe_execve26` | `kprobe/sys_execvea26` | All measured kernels | `helper FnGetCurrentTask is outside the modeled signatures` |
| cilium/ebpf | `manyprogs-el.elf:kprobe_execve27` | `kprobe/sys_execvea27` | All measured kernels | `helper FnGetCurrentTask is outside the modeled signatures` |
| cilium/ebpf | `manyprogs-el.elf:kprobe_execve28` | `kprobe/sys_execvea28` | All measured kernels | `helper FnGetCurrentTask is outside the modeled signatures` |
| cilium/ebpf | `manyprogs-el.elf:kprobe_execve29` | `kprobe/sys_execvea29` | All measured kernels | `helper FnGetCurrentTask is outside the modeled signatures` |
| cilium/ebpf | `manyprogs-el.elf:kprobe_execve3` | `kprobe/sys_execvea3` | All measured kernels | `helper FnGetCurrentTask is outside the modeled signatures` |
| cilium/ebpf | `manyprogs-el.elf:kprobe_execve4` | `kprobe/sys_execvea4` | All measured kernels | `helper FnGetCurrentTask is outside the modeled signatures` |
| cilium/ebpf | `manyprogs-el.elf:kprobe_execve5` | `kprobe/sys_execvea5` | All measured kernels | `helper FnGetCurrentTask is outside the modeled signatures` |
| cilium/ebpf | `manyprogs-el.elf:kprobe_execve6` | `kprobe/sys_execvea6` | All measured kernels | `helper FnGetCurrentTask is outside the modeled signatures` |
| cilium/ebpf | `manyprogs-el.elf:kprobe_execve7` | `kprobe/sys_execvea7` | All measured kernels | `helper FnGetCurrentTask is outside the modeled signatures` |
| cilium/ebpf | `manyprogs-el.elf:kprobe_execve8` | `kprobe/sys_execvea8` | All measured kernels | `helper FnGetCurrentTask is outside the modeled signatures` |
| cilium/ebpf | `manyprogs-el.elf:kprobe_execve9` | `kprobe/sys_execvea9` | All measured kernels | `helper FnGetCurrentTask is outside the modeled signatures` |
| libbpf-bootstrap | `c/bootstrap.bpf.o:handle_exec` | `tp/sched/sched_process_exec` | All measured kernels | `helper FnGetCurrentTask is outside the modeled signatures` |
| libbpf-bootstrap | `c/bootstrap.bpf.o:handle_exit` | `tp/sched/sched_process_exit` | All measured kernels | `helper FnGetCurrentTask is outside the modeled signatures` |
| libbpf-bootstrap | `c/bootstrap_legacy.bpf.o:handle_exec` | `tp/sched/sched_process_exec` | All measured kernels | `helper FnGetCurrentTask is outside the modeled signatures` |
| libbpf-bootstrap | `c/bootstrap_legacy.bpf.o:handle_exit` | `tp/sched/sched_process_exit` | All measured kernels | `helper FnGetCurrentTask is outside the modeled signatures` |

### Object or symbol without a loadable program entry point

| Corpus | Object and program | Section | Kernel | Diagnostic |
| --- | --- | --- | --- | --- |
| cilium/ebpf | `arena-eb.elf` | — | All measured kernels | `ELF contains no BPF program entry points` |
| cilium/ebpf | `arena-el.elf` | — | All measured kernels | `ELF contains no BPF program entry points` |
| cilium/ebpf | `invalid_map-eb.elf` | — | All measured kernels | `ELF contains no BPF program entry points` |
| cilium/ebpf | `invalid_map-el.elf` | — | All measured kernels | `ELF contains no BPF program entry points` |
| cilium/ebpf | `iproute2_map_compat-eb.elf` | — | All measured kernels | `ELF contains no BPF program entry points` |
| cilium/ebpf | `iproute2_map_compat-el.elf` | — | All measured kernels | `ELF contains no BPF program entry points` |
| cilium/ebpf | `loader-clang-14-el.elf:global_fn3` | `other` | All measured kernels | `program type UnspecifiedProgram is outside the modeled contexts` |
| cilium/ebpf | `loader-clang-14-el.elf:static_fn` | `static` | All measured kernels | `program type UnspecifiedProgram is outside the modeled contexts` |
| cilium/ebpf | `loader-clang-17-el.elf:global_fn3` | `other` | All measured kernels | `program type UnspecifiedProgram is outside the modeled contexts` |
| cilium/ebpf | `loader-clang-17-el.elf:static_fn` | `static` | All measured kernels | `program type UnspecifiedProgram is outside the modeled contexts` |
| cilium/ebpf | `loader-clang-22-el.elf:global_fn3` | `other` | All measured kernels | `program type UnspecifiedProgram is outside the modeled contexts` |
| cilium/ebpf | `loader-clang-22-el.elf:static_fn` | `static` | All measured kernels | `program type UnspecifiedProgram is outside the modeled contexts` |
| cilium/ebpf | `loader_nobtf-el.elf:global_fn3` | `other` | All measured kernels | `program type UnspecifiedProgram is outside the modeled contexts` |
| cilium/ebpf | `loader_nobtf-el.elf:static_fn` | `static` | All measured kernels | `program type UnspecifiedProgram is outside the modeled contexts` |
| cilium/ebpf | `map_spin_lock-eb.elf` | — | All measured kernels | `ELF contains no BPF program entry points` |
| cilium/ebpf | `map_spin_lock-el.elf` | — | All measured kernels | `ELF contains no BPF program entry points` |

### Unmodeled Tracing program type

| Corpus | Object and program | Section | Kernel | Diagnostic |
| --- | --- | --- | --- | --- |
| cilium/ebpf | `fentry_fexit-el.elf:trace_on_entry` | `fentry/target` | All measured kernels | `program type Tracing is outside the modeled contexts` |
| cilium/ebpf | `fentry_fexit-el.elf:trace_on_exit` | `fexit/target` | All measured kernels | `program type Tracing is outside the modeled contexts` |
| cilium/ebpf | `kfunc-el.elf:benchmark` | `fentry/bpf_fentry_test2` | All measured kernels | `program type Tracing is outside the modeled contexts` |
| cilium/ebpf | `kfunc-el.elf:call_weak_kfunc` | `tp_btf/task_newtask` | All measured kernels | `program type Tracing is outside the modeled contexts` |
| cilium/ebpf | `kfunc-el.elf:weak_kfunc_missing` | `tp_btf/task_newtask` | All measured kernels | `program type Tracing is outside the modeled contexts` |
| libbpf-bootstrap | `c/fentry.bpf.o:do_unlinkat` | `fentry/do_unlinkat` | All measured kernels | `program type Tracing is outside the modeled contexts` |
| libbpf-bootstrap | `c/fentry.bpf.o:do_unlinkat_exit` | `fexit/do_unlinkat` | All measured kernels | `program type Tracing is outside the modeled contexts` |
| libbpf-bootstrap | `c/task_iter.bpf.o:get_tasks` | `iter/task` | All measured kernels | `program type Tracing is outside the modeled contexts` |

### Unresolved or unmodeled kfunc

| Corpus | Object and program | Section | Kernel | Diagnostic |
| --- | --- | --- | --- | --- |
| cilium/ebpf | `errors-el.elf:poisoned_kfunc` | `socket` | All measured kernels | `kfunc invalid_kfunc cannot be resolved from target BTF` |
| cilium/ebpf | `invalid-kfunc-el.elf:call_kfunc` | `tc` | 7.0.0-1020-azure, 5.15.221, 6.8.10 | `kfunc bpf_kfunc_call_test_mem_len_pass1 cannot be resolved from target BTF` |
| cilium/ebpf | `invalid-kfunc-el.elf:call_kfunc` | `tc` | 6.1.194 | `kfunc bpf_kfunc_call_test_mem_len_pass1 is outside the modeled program types, privileges or kernel profile` |
| cilium/ebpf | `kfunc-el.elf:call_kfunc` | `tc` | 7.0.0-1020-azure, 5.15.221 | `kfunc bpf_skb_ct_lookup cannot be resolved from target BTF` |
| cilium/ebpf | `kfunc-el.elf:call_kfunc` | `tc` | 6.8.10 | `kfunc bpf_skb_ct_lookup has no verified flag and argument model` |
| cilium/ebpf | `kfunc-el.elf:call_kfunc` | `tc` | 6.1.194 | `kfunc bpf_skb_ct_lookup is outside the modeled program types, privileges or kernel profile` |
| cilium/ebpf | `kfunc-kmod-el.elf:call_kfunc` | `tc` | All measured kernels | `kfunc bpf_testmod_test_mod_kfunc cannot be resolved from target BTF` |
| golden | `kfunc_calls.o:bad_task_reference_leak` | `xdp` | 5.15.221, 6.1.194 | `kfunc bpf_task_from_pid cannot be resolved from target BTF` |
| golden | `kfunc_calls.o:good_task_acquire` | `xdp` | 5.15.221, 6.1.194 | `kfunc bpf_task_from_pid cannot be resolved from target BTF` |
| golden | `kfunc_calls.o:good_task_lookup` | `xdp` | 5.15.221, 6.1.194 | `kfunc bpf_task_from_pid cannot be resolved from target BTF` |

### ELF loader could not construct a program

| Corpus | Object and program | Section | Kernel | Diagnostic |
| --- | --- | --- | --- | --- |
| cilium/ebpf | `invalid_btf_map_init-eb.elf` | — | All measured kernels | `ELF input: load BTF maps: section .maps: map hash_map: initializing BTF map definitions: not supported` |
| cilium/ebpf | `invalid_btf_map_init-el.elf` | — | All measured kernels | `ELF input: load BTF maps: section .maps: map hash_map: initializing BTF map definitions: not supported` |
| cilium/ebpf | `invalid_map_static-eb.elf` | — | All measured kernels | `ELF input: load programs: section xdp: offset 32 in section xdp: relocating instruction: possible erroneous static qualifier on map definition: found reference to ""` |
| cilium/ebpf | `invalid_map_static-el.elf` | — | All measured kernels | `ELF input: load programs: section xdp: offset 32 in section xdp: relocating instruction: possible erroneous static qualifier on map definition: found reference to ""` |
| libbpf-bootstrap | `c/usdt.bpf.o` | — | All measured kernels | `ELF input: load programs: section .text: offset 64 in section .text: relocating instruction: map "__bpf_usdt_ip_to_spec_id": unsupported binding: STB_WEAK` |

### Unresolved map relocation

| Corpus | Object and program | Section | Kernel | Diagnostic |
| --- | --- | --- | --- | --- |
| cilium/ebpf | `kconfig-el.elf:kconfig` | `socket` | All measured kernels | `map relocation "" has no map specification` |
| libbpf-bootstrap | `c/ksyscall.bpf.o:entry_probe` | `ksyscall/kill` | All measured kernels | `map relocation "" has no map specification` |
| libbpf-bootstrap | `c/ksyscall.bpf.o:tgkill_entry` | `ksyscall/tgkill` | All measured kernels | `map relocation "" has no map specification` |

### Unresolved subprogram relocation

| Corpus | Object and program | Section | Kernel | Diagnostic |
| --- | --- | --- | --- | --- |
| cilium/ebpf | `fwd_decl-el.elf:call_fwd` | `socket` | All measured kernels | `subprogram "fwd" is unresolved` |
| cilium/ebpf | `linked1-el.elf:entry_l2` | `socket` | All measured kernels | `subprogram "l2" is unresolved` |
| cilium/ebpf | `linked2-el.elf:entry_l1` | `socket` | All measured kernels | `subprogram "l1" is unresolved` |

### Unmodeled PerfEvent program type

| Corpus | Object and program | Section | Kernel | Diagnostic |
| --- | --- | --- | --- | --- |
| libbpf-bootstrap | `c/profile.bpf.o:profile` | `perf_event` | All measured kernels | `program type PerfEvent is outside the modeled contexts` |
| libbpf-bootstrap | `rust/profile/src/bpf/profile.bpf.o:profile` | `perf_event` | All measured kernels | `program type PerfEvent is outside the modeled contexts` |

### Function pointer, callback or indirect call

| Corpus | Object and program | Section | Kernel | Diagnostic |
| --- | --- | --- | --- | --- |
| cilium/ebpf | `subprog_reloc-el.elf:fp_relocation` | `xdp` | All measured kernels | `BPF function addresses and indirect calls are outside the modeled instruction set` |

### Unmodeled Extension program type

| Corpus | Object and program | Section | Kernel | Diagnostic |
| --- | --- | --- | --- | --- |
| cilium/ebpf | `freplace-el.elf:replacement` | `freplace/subprog` | All measured kernels | `program type Extension is outside the modeled contexts` |

### Unmodeled LSM program type

| Corpus | Object and program | Section | Kernel | Diagnostic |
| --- | --- | --- | --- | --- |
| libbpf-bootstrap | `c/lsm.bpf.o:lsm_bpf` | `lsm/bpf` | All measured kernels | `program type LSM is outside the modeled contexts` |

### Unmodeled SkLookup program type

| Corpus | Object and program | Section | Kernel | Diagnostic |
| --- | --- | --- | --- | --- |
| cilium/ebpf | `constants-el.elf:freeze_rodata` | `sk_lookup/` | All measured kernels | `program type SkLookup is outside the modeled contexts` |

### Unmodeled StructOps program type

| Corpus | Object and program | Section | Kernel | Diagnostic |
| --- | --- | --- | --- | --- |
| cilium/ebpf | `struct_ops-el.elf:test_1` | `struct_ops/test_1` | All measured kernels | `program type StructOps is outside the modeled contexts` |

### Unmodeled helper BuiltinFunc(195896080)

| Corpus | Object and program | Section | Kernel | Diagnostic |
| --- | --- | --- | --- | --- |
| cilium/ebpf | `errors-el.elf:poisoned_single` | `socket` | All measured kernels | `helper BuiltinFunc(195896080) is outside the modeled signatures` |

### Unmodeled helper FnGetNsCurrentPidTgid

| Corpus | Object and program | Section | Kernel | Diagnostic |
| --- | --- | --- | --- | --- |
| libbpf-bootstrap | `c/minimal_ns.bpf.o:handle_tp` | `tp/syscalls/sys_enter_write` | All measured kernels | `helper FnGetNsCurrentPidTgid is outside the modeled signatures` |

### Unmodeled memory mode AtomicMode

| Corpus | Object and program | Section | Kernel | Diagnostic |
| --- | --- | --- | --- | --- |
| cilium/ebpf | `variables-el.elf:add_atomic` | `socket` | All measured kernels | `memory mode AtomicMode is outside the selected kernel profile` |

## Verdict disagreements

| First reported blocker | Distinct cases by corpus |
| --- | --- |
| R008 REJECT vs ACCEPT | libbpf-bootstrap 1 |
| R011 REJECT vs ACCEPT | golden 1 |

### R008 REJECT vs ACCEPT

| Corpus | Object and program | Section | Kernel | Diagnostic |
| --- | --- | --- | --- | --- |
| libbpf-bootstrap | `rust/xdp/src/bpf/xdppass.bpf.o:xdp_pass` | `xdp` | All measured kernels | `Sub cannot combine packet_end and packet / kernel log: processed 8 insns (limit 1000000) max_states_per_insn 0 total_states 0 peak_states 0 mark_read 0` |

### R011 REJECT vs ACCEPT

| Corpus | Object and program | Section | Kernel | Diagnostic |
| --- | --- | --- | --- | --- |
| golden | `bad_r011.o:bad_r011` | `socket` | All measured kernels | `R0 must contain a scalar return value at exit / kernel log: processed 2 insns (limit 1000000) max_states_per_insn 0 total_states 0 peak_states 0 mark_read 0` |

## Kernel unavailable

| First reported blocker | Distinct cases by corpus |
| --- | --- |
| Big-endian object on a little-endian guest or host | cilium/ebpf 81 |
| Object or symbol without a loadable program entry point | cilium/ebpf 24 |
| Kernel harness could not prepare a map | cilium/ebpf 4, libbpf-bootstrap 2 |
| Kfunc missing or incompatible with the target | cilium/ebpf 3, golden 3 |
| Attach target or kernel program type unavailable | cilium/ebpf 3, libbpf-bootstrap 2 |
| ELF loader could not construct a program | cilium/ebpf 4, libbpf-bootstrap 1 |
| Unresolved subprogram relocation | cilium/ebpf 3 |

### Big-endian object on a little-endian guest or host

| Corpus | Object and program | Section | Kernel | Diagnostic |
| --- | --- | --- | --- | --- |
| cilium/ebpf | `btf_map_init-eb.elf:tail_1` | `socket/tail` | All measured kernels | `can't load BigEndian program on LittleEndian` |
| cilium/ebpf | `constants-eb.elf:freeze_rodata` | `sk_lookup/` | All measured kernels | `can't load BigEndian program on LittleEndian` |
| cilium/ebpf | `errors-eb.elf:poisoned_double` | — | All measured kernels | `can't load BigEndian program on LittleEndian` |
| cilium/ebpf | `errors-eb.elf:poisoned_kfunc` | `socket` | All measured kernels | `can't load BigEndian program on LittleEndian` |
| cilium/ebpf | `errors-eb.elf:poisoned_single` | — | All measured kernels | `can't load BigEndian program on LittleEndian` |
| cilium/ebpf | `fentry_fexit-eb.elf:target` | `tc` | All measured kernels | `can't load BigEndian program on LittleEndian` |
| cilium/ebpf | `fentry_fexit-eb.elf:trace_on_entry` | `fentry/target` | All measured kernels | `can't load BigEndian program on LittleEndian` |
| cilium/ebpf | `fentry_fexit-eb.elf:trace_on_exit` | `fexit/target` | All measured kernels | `can't load BigEndian program on LittleEndian` |
| cilium/ebpf | `freplace-eb.elf:replacement` | `freplace/subprog` | All measured kernels | `can't load BigEndian program on LittleEndian` |
| cilium/ebpf | `freplace-eb.elf:sched_process_exec` | `raw_tracepoint/sched_process_exec` | All measured kernels | `can't load BigEndian program on LittleEndian` |
| cilium/ebpf | `fwd_decl-eb.elf:call_fwd` | `socket` | All measured kernels | `can't load BigEndian program on LittleEndian` |
| cilium/ebpf | `invalid-kfunc-eb.elf:call_kfunc` | `tc` | All measured kernels | `can't load BigEndian program on LittleEndian` |
| cilium/ebpf | `kfunc-eb.elf:benchmark` | `fentry/bpf_fentry_test2` | All measured kernels | `can't load BigEndian program on LittleEndian` |
| cilium/ebpf | `kfunc-eb.elf:call_kfunc` | `tc` | All measured kernels | `can't load BigEndian program on LittleEndian` |
| cilium/ebpf | `kfunc-eb.elf:call_weak_kfunc` | `tp_btf/task_newtask` | All measured kernels | `can't load BigEndian program on LittleEndian` |
| cilium/ebpf | `kfunc-eb.elf:weak_kfunc_missing` | `tp_btf/task_newtask` | All measured kernels | `can't load BigEndian program on LittleEndian` |
| cilium/ebpf | `kfunc-kmod-eb.elf:call_kfunc` | `tc` | All measured kernels | `can't load BigEndian program on LittleEndian` |
| cilium/ebpf | `ksym-eb.elf:ksym_missing_test` | `socket` | All measured kernels | `can't load BigEndian program on LittleEndian` |
| cilium/ebpf | `ksym-eb.elf:ksym_test` | `socket` | All measured kernels | `can't load BigEndian program on LittleEndian` |
| cilium/ebpf | `loader-clang-14-eb.elf:anon_const` | `socket/4` | All measured kernels | `can't load BigEndian program on LittleEndian` |
| cilium/ebpf | `loader-clang-14-eb.elf:asm_relocation` | `socket/2` | All measured kernels | `can't load BigEndian program on LittleEndian` |
| cilium/ebpf | `loader-clang-14-eb.elf:data_sections` | `socket/3` | All measured kernels | `can't load BigEndian program on LittleEndian` |
| cilium/ebpf | `loader-clang-14-eb.elf:no_relocation` | `socket` | All measured kernels | `can't load BigEndian program on LittleEndian` |
| cilium/ebpf | `loader-clang-14-eb.elf:xdp_prog` | `xdp` | All measured kernels | `can't load BigEndian program on LittleEndian` |
| cilium/ebpf | `loader-clang-17-eb.elf:anon_const` | `socket/4` | All measured kernels | `can't load BigEndian program on LittleEndian` |
| cilium/ebpf | `loader-clang-17-eb.elf:asm_relocation` | `socket/2` | All measured kernels | `can't load BigEndian program on LittleEndian` |
| cilium/ebpf | `loader-clang-17-eb.elf:data_sections` | `socket/3` | All measured kernels | `can't load BigEndian program on LittleEndian` |
| cilium/ebpf | `loader-clang-17-eb.elf:no_relocation` | `socket` | All measured kernels | `can't load BigEndian program on LittleEndian` |
| cilium/ebpf | `loader-clang-17-eb.elf:xdp_prog` | `xdp` | All measured kernels | `can't load BigEndian program on LittleEndian` |
| cilium/ebpf | `loader-clang-22-eb.elf:anon_const` | `socket/4` | All measured kernels | `can't load BigEndian program on LittleEndian` |
| cilium/ebpf | `loader-clang-22-eb.elf:asm_relocation` | `socket/2` | All measured kernels | `can't load BigEndian program on LittleEndian` |
| cilium/ebpf | `loader-clang-22-eb.elf:data_sections` | `socket/3` | All measured kernels | `can't load BigEndian program on LittleEndian` |
| cilium/ebpf | `loader-clang-22-eb.elf:no_relocation` | `socket` | All measured kernels | `can't load BigEndian program on LittleEndian` |
| cilium/ebpf | `loader-clang-22-eb.elf:xdp_prog` | `xdp` | All measured kernels | `can't load BigEndian program on LittleEndian` |
| cilium/ebpf | `loader_nobtf-eb.elf:anon_const` | `socket/4` | All measured kernels | `can't load BigEndian program on LittleEndian` |
| cilium/ebpf | `loader_nobtf-eb.elf:asm_relocation` | `socket/2` | All measured kernels | `can't load BigEndian program on LittleEndian` |
| cilium/ebpf | `loader_nobtf-eb.elf:data_sections` | `socket/3` | All measured kernels | `can't load BigEndian program on LittleEndian` |
| cilium/ebpf | `loader_nobtf-eb.elf:no_relocation` | `socket` | All measured kernels | `can't load BigEndian program on LittleEndian` |
| cilium/ebpf | `loader_nobtf-eb.elf:xdp_prog` | `xdp` | All measured kernels | `can't load BigEndian program on LittleEndian` |
| cilium/ebpf | `manyprogs-eb.elf:kprobe_execve0` | — | All measured kernels | `can't load BigEndian program on LittleEndian` |
| cilium/ebpf | `manyprogs-eb.elf:kprobe_execve1` | — | All measured kernels | `can't load BigEndian program on LittleEndian` |
| cilium/ebpf | `manyprogs-eb.elf:kprobe_execve10` | — | All measured kernels | `can't load BigEndian program on LittleEndian` |
| cilium/ebpf | `manyprogs-eb.elf:kprobe_execve11` | — | All measured kernels | `can't load BigEndian program on LittleEndian` |
| cilium/ebpf | `manyprogs-eb.elf:kprobe_execve12` | — | All measured kernels | `can't load BigEndian program on LittleEndian` |
| cilium/ebpf | `manyprogs-eb.elf:kprobe_execve13` | — | All measured kernels | `can't load BigEndian program on LittleEndian` |
| cilium/ebpf | `manyprogs-eb.elf:kprobe_execve14` | — | All measured kernels | `can't load BigEndian program on LittleEndian` |
| cilium/ebpf | `manyprogs-eb.elf:kprobe_execve15` | — | All measured kernels | `can't load BigEndian program on LittleEndian` |
| cilium/ebpf | `manyprogs-eb.elf:kprobe_execve16` | — | All measured kernels | `can't load BigEndian program on LittleEndian` |
| cilium/ebpf | `manyprogs-eb.elf:kprobe_execve17` | — | All measured kernels | `can't load BigEndian program on LittleEndian` |
| cilium/ebpf | `manyprogs-eb.elf:kprobe_execve18` | — | All measured kernels | `can't load BigEndian program on LittleEndian` |
| cilium/ebpf | `manyprogs-eb.elf:kprobe_execve19` | — | All measured kernels | `can't load BigEndian program on LittleEndian` |
| cilium/ebpf | `manyprogs-eb.elf:kprobe_execve2` | — | All measured kernels | `can't load BigEndian program on LittleEndian` |
| cilium/ebpf | `manyprogs-eb.elf:kprobe_execve20` | — | All measured kernels | `can't load BigEndian program on LittleEndian` |
| cilium/ebpf | `manyprogs-eb.elf:kprobe_execve21` | — | All measured kernels | `can't load BigEndian program on LittleEndian` |
| cilium/ebpf | `manyprogs-eb.elf:kprobe_execve22` | — | All measured kernels | `can't load BigEndian program on LittleEndian` |
| cilium/ebpf | `manyprogs-eb.elf:kprobe_execve23` | — | All measured kernels | `can't load BigEndian program on LittleEndian` |
| cilium/ebpf | `manyprogs-eb.elf:kprobe_execve24` | — | All measured kernels | `can't load BigEndian program on LittleEndian` |
| cilium/ebpf | `manyprogs-eb.elf:kprobe_execve25` | — | All measured kernels | `can't load BigEndian program on LittleEndian` |
| cilium/ebpf | `manyprogs-eb.elf:kprobe_execve26` | — | All measured kernels | `can't load BigEndian program on LittleEndian` |
| cilium/ebpf | `manyprogs-eb.elf:kprobe_execve27` | — | All measured kernels | `can't load BigEndian program on LittleEndian` |
| cilium/ebpf | `manyprogs-eb.elf:kprobe_execve28` | — | All measured kernels | `can't load BigEndian program on LittleEndian` |
| cilium/ebpf | `manyprogs-eb.elf:kprobe_execve29` | — | All measured kernels | `can't load BigEndian program on LittleEndian` |
| cilium/ebpf | `manyprogs-eb.elf:kprobe_execve3` | — | All measured kernels | `can't load BigEndian program on LittleEndian` |
| cilium/ebpf | `manyprogs-eb.elf:kprobe_execve4` | — | All measured kernels | `can't load BigEndian program on LittleEndian` |
| cilium/ebpf | `manyprogs-eb.elf:kprobe_execve5` | — | All measured kernels | `can't load BigEndian program on LittleEndian` |
| cilium/ebpf | `manyprogs-eb.elf:kprobe_execve6` | — | All measured kernels | `can't load BigEndian program on LittleEndian` |
| cilium/ebpf | `manyprogs-eb.elf:kprobe_execve7` | — | All measured kernels | `can't load BigEndian program on LittleEndian` |
| cilium/ebpf | `manyprogs-eb.elf:kprobe_execve8` | — | All measured kernels | `can't load BigEndian program on LittleEndian` |
| cilium/ebpf | `manyprogs-eb.elf:kprobe_execve9` | — | All measured kernels | `can't load BigEndian program on LittleEndian` |
| cilium/ebpf | `raw_tracepoint-eb.elf:sched_process_exec` | `raw_tracepoint/sched_process_exec` | All measured kernels | `can't load BigEndian program on LittleEndian` |
| cilium/ebpf | `strings-eb.elf:filter` | `xdp` | All measured kernels | `can't load BigEndian program on LittleEndian` |
| cilium/ebpf | `struct_ops-eb.elf:test_1` | `struct_ops/test_1` | All measured kernels | `can't load BigEndian program on LittleEndian` |
| cilium/ebpf | `subprog_reloc-eb.elf:fp_relocation` | `xdp` | All measured kernels | `can't load BigEndian program on LittleEndian` |
| cilium/ebpf | `variables-eb.elf:add_atomic` | `socket` | All measured kernels | `can't load BigEndian program on LittleEndian` |
| cilium/ebpf | `variables-eb.elf:check_array` | `socket` | All measured kernels | `can't load BigEndian program on LittleEndian` |
| cilium/ebpf | `variables-eb.elf:check_struct` | `socket` | All measured kernels | `can't load BigEndian program on LittleEndian` |
| cilium/ebpf | `variables-eb.elf:check_struct_pad` | `socket` | All measured kernels | `can't load BigEndian program on LittleEndian` |
| cilium/ebpf | `variables-eb.elf:get_bss` | `socket` | All measured kernels | `can't load BigEndian program on LittleEndian` |
| cilium/ebpf | `variables-eb.elf:get_data` | `socket` | All measured kernels | `can't load BigEndian program on LittleEndian` |
| cilium/ebpf | `variables-eb.elf:get_rodata` | `socket` | All measured kernels | `can't load BigEndian program on LittleEndian` |
| cilium/ebpf | `variables-eb.elf:set_vars` | `socket` | All measured kernels | `can't load BigEndian program on LittleEndian` |

### Object or symbol without a loadable program entry point

| Corpus | Object and program | Section | Kernel | Diagnostic |
| --- | --- | --- | --- | --- |
| cilium/ebpf | `arena-eb.elf` | — | All measured kernels | `ELF contains no BPF program entry points` |
| cilium/ebpf | `arena-el.elf` | — | All measured kernels | `ELF contains no BPF program entry points` |
| cilium/ebpf | `invalid_map-eb.elf` | — | All measured kernels | `ELF contains no BPF program entry points` |
| cilium/ebpf | `invalid_map-el.elf` | — | All measured kernels | `ELF contains no BPF program entry points` |
| cilium/ebpf | `iproute2_map_compat-eb.elf` | — | All measured kernels | `ELF contains no BPF program entry points` |
| cilium/ebpf | `iproute2_map_compat-el.elf` | — | All measured kernels | `ELF contains no BPF program entry points` |
| cilium/ebpf | `loader-clang-14-eb.elf:global_fn3` | `other` | All measured kernels | `can't load program of unspecified type` |
| cilium/ebpf | `loader-clang-14-eb.elf:static_fn` | `static` | All measured kernels | `can't load program of unspecified type` |
| cilium/ebpf | `loader-clang-14-el.elf:global_fn3` | `other` | All measured kernels | `can't load program of unspecified type` |
| cilium/ebpf | `loader-clang-14-el.elf:static_fn` | `static` | All measured kernels | `can't load program of unspecified type` |
| cilium/ebpf | `loader-clang-17-eb.elf:global_fn3` | `other` | All measured kernels | `can't load program of unspecified type` |
| cilium/ebpf | `loader-clang-17-eb.elf:static_fn` | `static` | All measured kernels | `can't load program of unspecified type` |
| cilium/ebpf | `loader-clang-17-el.elf:global_fn3` | `other` | All measured kernels | `can't load program of unspecified type` |
| cilium/ebpf | `loader-clang-17-el.elf:static_fn` | `static` | All measured kernels | `can't load program of unspecified type` |
| cilium/ebpf | `loader-clang-22-eb.elf:global_fn3` | `other` | All measured kernels | `can't load program of unspecified type` |
| cilium/ebpf | `loader-clang-22-eb.elf:static_fn` | `static` | All measured kernels | `can't load program of unspecified type` |
| cilium/ebpf | `loader-clang-22-el.elf:global_fn3` | `other` | All measured kernels | `can't load program of unspecified type` |
| cilium/ebpf | `loader-clang-22-el.elf:static_fn` | `static` | All measured kernels | `can't load program of unspecified type` |
| cilium/ebpf | `loader_nobtf-eb.elf:global_fn3` | `other` | All measured kernels | `can't load program of unspecified type` |
| cilium/ebpf | `loader_nobtf-eb.elf:static_fn` | `static` | All measured kernels | `can't load program of unspecified type` |
| cilium/ebpf | `loader_nobtf-el.elf:global_fn3` | `other` | All measured kernels | `can't load program of unspecified type` |
| cilium/ebpf | `loader_nobtf-el.elf:static_fn` | `static` | All measured kernels | `can't load program of unspecified type` |
| cilium/ebpf | `map_spin_lock-eb.elf` | — | All measured kernels | `ELF contains no BPF program entry points` |
| cilium/ebpf | `map_spin_lock-el.elf` | — | All measured kernels | `ELF contains no BPF program entry points` |

### Kernel harness could not prepare a map

| Corpus | Object and program | Section | Kernel | Diagnostic |
| --- | --- | --- | --- | --- |
| cilium/ebpf | `btf_map_init-eb.elf:tail_main` | `socket/main` | All measured kernels | `create map prog_array_init: populating map: putting value: key 1: marshal value: string doesn't marshal to 4 bytes` |
| cilium/ebpf | `btf_map_init-el.elf:tail_main` | `socket/main` | All measured kernels | `create map prog_array_init: populating map: putting value: key 1: marshal value: string doesn't marshal to 4 bytes` |
| cilium/ebpf | `kconfig-eb.elf:kconfig` | `socket` | All measured kernels | `no specification for map ` |
| cilium/ebpf | `kconfig-el.elf:kconfig` | `socket` | All measured kernels | `no specification for map ` |
| libbpf-bootstrap | `c/ksyscall.bpf.o:entry_probe` | `ksyscall/kill` | All measured kernels | `no specification for map ` |
| libbpf-bootstrap | `c/ksyscall.bpf.o:tgkill_entry` | `ksyscall/tgkill` | All measured kernels | `no specification for map ` |

### Kfunc missing or incompatible with the target

| Corpus | Object and program | Section | Kernel | Diagnostic |
| --- | --- | --- | --- | --- |
| cilium/ebpf | `invalid-kfunc-el.elf:call_kfunc` | `tc` | 6.1.194 | `fixing up kfuncs: kfunc "bpf_kfunc_call_test_mem_len_pass1": function param mismatch: incompatible types` |
| cilium/ebpf | `invalid-kfunc-el.elf:call_kfunc` | `tc` | 7.0.0-1020-azure, 5.15.221, 6.8.10 | `fixing up kfuncs: kfunc "bpf_kfunc_call_test_mem_len_pass1": not supported` |
| cilium/ebpf | `kfunc-el.elf:call_kfunc` | `tc` | 5.15.221 | `fixing up kfuncs: kfunc "bpf_skb_ct_lookup": not supported` |
| cilium/ebpf | `kfunc-kmod-el.elf:call_kfunc` | `tc` | All measured kernels | `fixing up kfuncs: kfunc "bpf_testmod_test_mod_kfunc": not supported` |
| golden | `kfunc_calls.o:bad_task_reference_leak` | `xdp` | 5.15.221, 6.1.194 | `fixing up kfuncs: kfunc "bpf_task_from_pid": not supported` |
| golden | `kfunc_calls.o:good_task_acquire` | `xdp` | 5.15.221, 6.1.194 | `fixing up kfuncs: kfunc "bpf_task_from_pid": not supported` |
| golden | `kfunc_calls.o:good_task_lookup` | `xdp` | 5.15.221, 6.1.194 | `fixing up kfuncs: kfunc "bpf_task_from_pid": not supported` |

### Attach target or kernel program type unavailable

| Corpus | Object and program | Section | Kernel | Diagnostic |
| --- | --- | --- | --- | --- |
| cilium/ebpf | `fentry_fexit-el.elf:trace_on_entry` | `fentry/target` | All measured kernels | `attach Tracing/TraceFEntry: fentry target not supported` |
| cilium/ebpf | `fentry_fexit-el.elf:trace_on_exit` | `fexit/target` | All measured kernels | `attach Tracing/TraceFExit: fexit target not supported` |
| cilium/ebpf | `struct_ops-el.elf:test_1` | `struct_ops/test_1` | All measured kernels | `lookup struct_ops kern type "bpf_testmod_ops": find target in modules: not found` |
| libbpf-bootstrap | `c/fentry.bpf.o:do_unlinkat` | `fentry/do_unlinkat` | 7.0.0-1020-azure | `attach Tracing/TraceFEntry: fentry do_unlinkat not supported` |
| libbpf-bootstrap | `c/fentry.bpf.o:do_unlinkat_exit` | `fexit/do_unlinkat` | 7.0.0-1020-azure | `attach Tracing/TraceFExit: fexit do_unlinkat not supported` |

### ELF loader could not construct a program

| Corpus | Object and program | Section | Kernel | Diagnostic |
| --- | --- | --- | --- | --- |
| cilium/ebpf | `invalid_btf_map_init-eb.elf` | — | All measured kernels | `load BTF maps: section .maps: map hash_map: initializing BTF map definitions: not supported` |
| cilium/ebpf | `invalid_btf_map_init-el.elf` | — | All measured kernels | `load BTF maps: section .maps: map hash_map: initializing BTF map definitions: not supported` |
| cilium/ebpf | `invalid_map_static-eb.elf` | — | All measured kernels | `load programs: section xdp: offset 32 in section xdp: relocating instruction: possible erroneous static qualifier on map definition: found reference to ""` |
| cilium/ebpf | `invalid_map_static-el.elf` | — | All measured kernels | `load programs: section xdp: offset 32 in section xdp: relocating instruction: possible erroneous static qualifier on map definition: found reference to ""` |
| libbpf-bootstrap | `c/usdt.bpf.o` | — | All measured kernels | `load programs: section .text: offset 64 in section .text: relocating instruction: map "__bpf_usdt_ip_to_spec_id": unsupported binding: STB_WEAK` |

### Unresolved subprogram relocation

| Corpus | Object and program | Section | Kernel | Diagnostic |
| --- | --- | --- | --- | --- |
| cilium/ebpf | `fwd_decl-el.elf:call_fwd` | `socket` | All measured kernels | `Call at insn 0: symbol "fwd": unsatisfied program reference` |
| cilium/ebpf | `linked1-el.elf:entry_l2` | `socket` | All measured kernels | `Call at insn 0: symbol "l2": unsatisfied program reference` |
| cilium/ebpf | `linked2-el.elf:entry_l1` | `socket` | All measured kernels | `Call at insn 0: symbol "l1": unsatisfied program reference` |
