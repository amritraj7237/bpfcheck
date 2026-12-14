# Contributing to bpfcheck

Start by running the included demo in the README. The goal is to keep verdicts reproducible and to give each diagnostic enough context for someone to fix their program.

## Find the right package

| Change | Start here |
| --- | --- |
| CLI or file selection | command and loader |
| Instruction offsets or basic blocks | cfg |
| Value bounds or register and stack state | domain and state |
| Helpers, program types or a verifier rule | helpers, progtypes and verifier |
| Text, JSON or SARIF | explain |
| Kernel comparison or test inputs | diff and testdata |

## Make and check a change

1. Create a branch for one change and describe the behavior you expect to improve.
2. Start from a small C or assembler example. Capture the checker result, the relevant instruction and, when available, the kernel version and verifier log.
3. Extend the existing rule test or add a small independent fixture. Use the adjacent input for the opposite verdict to check for regressions.
4. Run Go formatting, Go tests and Go vet. If the change affects verifier semantics, run the Linux differential job and check the false accepts, false rejects and unavailable cases. If you update expected fixture output, review the diff before committing it.
5. Open a pull request with the reason for the change, a short test report and any supported behavior that changes. The repository owner handles commit sign-off under the project’s sign-off requirement.

If you are learning eBPF, try changing the initialized register in the small demo, running the explanation, and finding its check in the verifier package. For a report of a Linux kernel issue, follow that kernel project’s disclosure process and use a private channel where appropriate.
