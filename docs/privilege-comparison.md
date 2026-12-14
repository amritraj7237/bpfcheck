# Privileged stack comparison

The [baseline differential run](https://github.com/amritraj7237/bpfcheck/actions/runs/49206694029) rechecked the signed release against the host and the pinned Linux profiles. The host, Linux 6.1.194 and Linux 6.8.10 reported these disagreements.

| Case | Strict diagnostic | Kernel load result |
| --- | --- | --- |
| `stack_00` | R004, stack bytes `[-17,-16)` | Accepted |
| `stack_03` | R004, stack bytes `[-24,-16)` | Accepted |
| `stack_06` | R004, stack bytes `[-24,-20)` | Accepted |
| `stack_09` | R004, stack bytes `[-22,-20)` | Accepted |
| `stack_12` | R004, stack bytes `[-20,-19)` | Accepted |
| `stack_15` | R004, stack bytes `[-48,-40)` | Accepted |
| `stack_18` | R004, stack bytes `[-36,-32)` | Accepted |
| `bad_r004` | R004, stack bytes `[-8,0)` | Accepted |
| `bad_r011` | R011, exit without a scalar in R0 | Accepted |

The baseline loader retained logs from rejected loads. The accepted cases in the table have empty kernel logs in its JSON artifacts. Subsequent comparison runs request a kernel trace when a load succeeds and the checker rejects it.

Privileged mode models in-bounds direct reads of uninitialized stack on the tested 6.1 and 6.8 profiles as an unknown scalar of the access width. The strict mode and the tested 5.15 profile retain R004 for those reads. Bounds, alignment and spilled-pointer rules still apply. R011 continues to require a scalar return in the checker so that a kernel configuration which permits pointer-valued returns cannot silently relax the project’s exit policy.

The privileged model treats both instruction widths of `data_end - data` as an unknown scalar. Linux `adjust_reg_min_max_vals()` takes this path for pointer subtraction with `allow_ptr_leaks`. The strict model rejects the subtraction. The XDP regression fixtures exercise the strict diagnostic and the root-kernel comparison. [Linux 5.15 verifier](https://github.com/torvalds/linux/blob/v5.15/kernel/bpf/verifier.c#L7494-L7509) · [Linux 6.8 verifier](https://github.com/torvalds/linux/blob/v6.8/kernel/bpf/verifier.c#L12956-L12974)

For `bad_r011`, Linux `check_return_code()` calls `is_pointer_value()`, which applies `allow_ptr_leaks`. The project retains R011 for pointer returns even in privileged mode. The accepted root load reports `processed 2 insns (limit 1000000) max_states_per_insn 0 total_states 0 peak_states 0 mark_read 0` in the baseline. [Return-value check](https://github.com/torvalds/linux/blob/v6.8/kernel/bpf/verifier.c#L15192-L15238) · [Per-case report](unsupported-breakdown.md)
