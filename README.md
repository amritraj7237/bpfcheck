# bpfcheck

bpfcheck predicts how a modeled Linux eBPF verifier profile will treat a compiled BPF ELF program. It explains each supported rejection with a rule, an instruction, and the path that reached it. The CLI runs offline on Windows and Linux. The separate differential test compares its decisions with a real Linux verifier.

## 20-second demo

```powershell
go build -o bpfcheck.exe ./cmd/bpfcheck
.\bpfcheck.exe .\testdata\valid.o
.\bpfcheck.exe .\testdata\uninitialized.o -explain
```

```text
demo: ACCEPT — all modeled paths pass the supported checks
demo: REJECT (R001) at instruction 0 — R2 is read before it is initialized
  insn 0: MovReg dst: r0 src: r2
  kernel-style message: register !read_ok
  path: 0
```

On Linux, build with `go build -o bpfcheck ./cmd/bpfcheck`, then use `./bpfcheck` and forward slashes. If Go is installed outside PowerShell’s PATH, invoke `& 'C:\Program Files\Go\bin\go.exe'` in place of `go`.

## Run on your own object

```bash
clang -O2 -g -target bpf -c testdata/c/bad_r005.c -o lookup.o
bpfcheck lookup.o -explain -kernel 6.8
bpfcheck -prog bad_r005 -json lookup.o
bpfcheck -sarif lookup.o > bpfcheck.sarif
bpfcheck -disasm lookup.o
bpfcheck -cfg lookup.o
```

| Option | Behavior |
| --- | --- |
| `-prog NAME` | Check one program from the ELF. The default checks every program. |
| `-explain` | Show each instruction on the witness path and its modeled effects. |
| `-json`, `-sarif` | Select a machine-readable output format. |
| `-disasm`, `-cfg` | Inspect the decoded bytecode or its basic blocks. |
| `-kernel 5.15`, `6.1`, `6.8` | Select the modeled instruction and verifier profile. The default is 6.8. |
| `-btf PATH` | Supply target kernel BTF for CO-RE relocations and kfunc prototypes. Kfunc analysis uses `/sys/kernel/btf/vmlinux` by default when present. |
| `-privileged` | Model privileged direct stack reads on the tested Linux 6.1 and 6.8 profiles and packet-length pointer subtraction. Root differential runs select this mode. |
| `-unprivileged` | Apply stricter pointer exposure checks on helper buffers and reject direct subprogram calls. |

Exit code `0` means every selected program passed the modeled checks. Code `1` means at least one program was rejected or requires unsupported semantics. Code `2` means an input or usage error. The verdict text distinguishes `REJECT` from `UNSUPPORTED`.

## Supported checks

| Rule | Condition |
| --- | --- |
| R001 | A path reads a register before it is initialized. |
| R002 | An instruction writes to the frame pointer, R10. |
| R003 | A stack access is misaligned or outside the 512-byte frame. |
| R004 | A stack read uses bytes that have not been initialized. |
| R005 | A map lookup result is dereferenced before its NULL check. |
| R006 | A map value access exceeds its bounds or violates its permissions. |
| R007 | A helper receives an incompatible argument, buffer, or program license. |
| R008 | Pointer arithmetic or pointer comparison violates the modeled rules. |
| R009 | Packet access exceeds the length proved by a comparison with `data_end`. |
| R010 | A jump has an invalid target or an instruction is unreachable. |
| R011 | A path has an invalid return value or termination could not be proved. |
| R012 | An instruction exposes pointer bytes. |
| R013 | A direct call recurses, exceeds eight call frames, or exceeds 512 combined stack bytes. |
| R014 | An argument violates a supported BTF function prototype. |
| R015 | A path exits with an unreleased ring-buffer or task reference. |
| R016 | A program reads or writes an invalid context field. |

The checker tracks scalar ranges, pointer provenance, stack initialization, and live references. Static subprograms use caller state. Global subprograms are checked independently using supported BTF types. Stack pointers retain their frame when passed into a callee. The supported contexts cover socket filters, XDP, x86-64 kprobes, tracepoints, `SCHED_CLS`, `CGROUP_SKB`, and raw tracepoints. Cgroup skb returns are checked against the ingress or egress loading rules. Classifier and unbound raw tracepoint returns must be scalar.

Modeled helpers cover map lookup, update, delete, queue and stack operations, ring buffers, perf output, probe reads, process identity, CPU and random values, tail calls, XDP redirection, and skb buffer reads. Helpers are checked against their program types and buffer requirements. The supported 6.8 kfuncs cover acquiring and releasing task references in XDP and `SCHED_CLS` programs.

## Build and verify

The Go toolchain must be 1.25 or newer for the pinned `cilium/ebpf` release. On Ubuntu 24.04 under WSL2, install an appropriate Go version and `clang llvm libbpf-dev`. `bpftool` is optional for inspecting kernel diagnostics. Normal analysis, unit tests and disassembly run without root. The differential suite requires a dedicated BPF-capable Linux machine or GitHub Actions runner.

```bash
go vet ./...
go test ./...
go test -v . -run '^Test(Golden|DisassemblyLLVM|CORE)$'
go test ./verifier -run '^$' -fuzz '^FuzzInstructions$' -fuzztime=15s
go test ./verifier -run '^$' -bench '^BenchmarkInstructions$'
```

The C fixtures require Clang with a BPF backend. Set `BPFCHECK_REQUIRE_CLANG=1` to make missing LLVM tools an error. Set `BPFCHECK_TARGET_BTF` to the guest’s `vmlinux` BTF for the dedicated CO-RE test. Use `go test . -run '^TestGolden$' -update` after reviewing an intentional diagnostic change.

## Differential agreement

| Corpus | What is compared |
| --- | --- |
| Synthetic programs | 144 labeled socket filter, XDP and kprobe cases across arithmetic, stack, branches, loops, packets, maps and helpers. |
| Project fixtures | 113 C programs covering verifier rules, helper calls, contexts and kfuncs. |
| cilium/ebpf | All 57 ELF objects in the pinned module’s test data. |
| libbpf-bootstrap | All 18 BPF C sources under the pinned `examples` tree, including those used by Rust examples. |

GitHub Actions records the running kernel, profile, verdicts, verifier logs, agreement, false accepts, false rejects, unsupported inputs and unavailable kernel results. The agreement denominator is the number of cases with two decisions. The report also includes the total corpus size, so omitted comparisons remain visible. The first-party gates are at least 100 comparisons at 95% agreement for the synthetic suite and at least 30 comparisons at 90% for the fixture suite. A false accept fails the differential test in any corpus.

The case inventory lists checker limitations, kernel load failures, and verdict disagreements with program and section names. [Differential gaps](docs/unsupported-breakdown.md)

The Linux `7.0.0-1020-azure` host used the 6.8 checker profile. The run artifacts record verdicts and the reasons for unpaired cases. [Validation record](docs/validation.json) · [GitHub Actions run](https://github.com/amritraj7237/bpfcheck/actions/runs/49269960508)

| Corpus | Total | Compared | Matched | Agreement | False accepts | False rejects | Checker unsupported | Kernel unavailable |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Synthetic programs | 144 | 144 | 144 | 100.00% | 0 | 0 | 0 | 0 |
| Project C fixtures | 113 | 113 | 112 | 99.12% | 0 | 1 | 0 | 0 |
| cilium/ebpf | 207 | 81 | 81 | 100.00% | 0 | 0 | 125 | 118 |
| libbpf-bootstrap | 29 | 21 | 21 | 100.00% | 0 | 0 | 8 | 3 |

The remaining disagreement is the R011 fixture on each kernel. The checker requires a scalar return while the privileged kernel loads this fixture with a pointer in R0. The two packet-length subtraction fixtures and the upstream XDP example agree with the measured kernels. [Privileged comparison](docs/privilege-comparison.md) · [Per-case kernel logs](docs/validation.json)

The profiles job boots each pinned kernel in an isolated QEMU guest and verifies its release before checking the same four corpora. The fractions show matching verdicts over paired decisions. [Guest artifacts](https://github.com/amritraj7237/bpfcheck/actions/runs/49269960508)

| Booted Linux kernel | Synthetic | Project C | cilium/ebpf | libbpf-bootstrap | False accepts | False rejects |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 5.15.221 | 144/144 | 105/106 | 81/81 | 21/21 | 0 | 1 |
| 6.1.194 | 144/144 | 109/110 | 81/81 | 21/21 | 0 | 1 |
| 6.8.10 | 144/144 | 112/113 | 81/81 | 21/21 | 0 | 1 |

The lowest paired agreement was 99.06%, meeting the 98% target. The under-10% unsupported target was missed for both upstream corpora. On the host, cilium/ebpf had 125/207 (60.39%) unsupported and libbpf-bootstrap had 8/29 (27.59%). [Full case inventory](docs/unsupported-breakdown.md)

## GitHub Actions

The composite action accepts a compiled BPF ELF object and outputs a SARIF file. The repository workflow publishes it as an artifact and checks the fixture’s C source location.

1. In the GitHub repository, open **Settings → Code security → Code scanning**. Some GitHub layouts list this under **Advanced Security**. Public repositories can use third-party SARIF uploads through Actions. [GitHub SARIF upload documentation](https://docs.github.com/en/code-security/how-tos/find-and-fix-code-vulnerabilities/integrate-with-existing-tools/upload-sarif-file)
2. In **Settings → Secrets and variables → Actions → Variables**, set the repository variable `BPFCHECK_UPLOAD_SARIF` to `true`.
3. Run **Verify bpfcheck**, then open **Security and quality → Code scanning** and look for `R005` at `testdata/sarif/lookup.c`. [Verified R005 alert](https://github.com/amritraj7237/bpfcheck/security/code-scanning/1)

## Limitations

The checker models little-endian targets. Byte order accounts for 91 of the 125 unsupported cilium/ebpf cases. Other blockers include objects without a loadable entry point, unresolved relocations, unknown kfunc contracts and an invalid helper ID. Libbpf-bootstrap has 8 unsupported cases from stack capture, ELF or map loading, and missing attach targets or unmodeled BTF contexts. [Case counts and diagnostics](docs/unsupported-breakdown.md)

Register-indirect calls remain unsupported. BTF-dependent program types require a known target and argument layout. Arbitrary fmod_ret contracts, extension targets, struct_ops registration, and unrecognized kfunc flags stay outside the model. The 5.15 and 6.1 profiles omit the v4 ISA additions, including long jumps and signed division. The tested profiles also leave may_goto and address-space casts unsupported.

The kernel load harness could not obtain a verdict for 118 cilium/ebpf and 3 libbpf-bootstrap cases on the host, compared with 121 and 5 in the round 2 baseline. The inventory lists each load failure, including incompatible byte order, missing targets, unresolved maps and older-kernel feature limits. [Baseline artifacts](https://github.com/amritraj7237/bpfcheck/actions/runs/49263061376) · [Kernel load failures](docs/unsupported-breakdown.md#kernel-unavailable)

## Contributing and references

Start with the [contribution guide](CONTRIBUTING.md). The [A2 project sheet](docs/bpfcheck-a2.pdf) summarizes the architecture and verification results.

- [Linux eBPF verifier](https://docs.kernel.org/bpf/verifier.html)
- [Linux 6.8 BPF instruction set](https://docs.kernel.org/6.8/bpf/standardization/instruction-set.html)
- [Linux BPF CO-RE](https://docs.kernel.org/bpf/libbpf/libbpf_overview.html)
- [cilium/ebpf](https://github.com/cilium/ebpf) and [libbpf-bootstrap](https://github.com/libbpf/libbpf-bootstrap)
- [PREVAIL](https://github.com/vbpf/prevail)

bpfcheck is licensed under Apache-2.0. The cilium/ebpf dependency is MIT-licensed.
