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
| `-btf PATH` | Supply target kernel BTF for CO-RE relocations, for example `/sys/kernel/btf/vmlinux`. |
| `-privileged` | Model privileged direct stack reads on the tested Linux 6.1 and 6.8 profiles. Root differential runs select this mode. |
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
| R011 | A path lacks a scalar exit value or termination could not be proved. |
| R012 | An instruction exposes pointer bytes. |

The verifier starts with 11 registers and a 512-byte stack. It tracks signed and unsigned scalar bounds, known and unknown bits, pointer types and offsets, stack initialization, map aliases, and packet bounds. It follows feasible branches, prunes covered states at joins, and processes at most one million instructions. The modeled contexts are socket filters, XDP, x86-64 kprobes and tracepoints. Supported helpers include map lookup, update, and delete, time, trace printing, and PID/TGID where the program type allows it.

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
| Project fixtures | 32 C programs including a passing and failing example for each rule. |
| cilium/ebpf | Pinned object files from the upstream module’s test corpus. |
| libbpf-bootstrap | Pinned upstream examples compiled with Clang. |

GitHub Actions records the running kernel, profile, verdicts, verifier logs, agreement, false accepts, false rejects, unsupported inputs and unavailable kernel results. The agreement denominator is the number of cases with two decisions. The report also includes the total corpus size, so omitted comparisons remain visible. The first-party gates are at least 100 comparisons at 95% agreement for the synthetic suite and at least 30 comparisons at 90% for the fixture suite. A false accept fails the differential test in any corpus.

The Linux 7.0 host run with the 6.8 checker profile produced these results. The [validation record](docs/validation.json) also records the guest-kernel evidence.

| Corpus | Total | Compared | Matched | Agreement | False accepts | False rejects |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Synthetic programs | 144 | 144 | 137 | 95.14% | 0 | 7 |
| Project C fixtures | 32 | 32 | 30 | 93.75% | 0 | 2 |
| cilium/ebpf | 9 | 4 | 4 | 100% | 0 | 0 |
| libbpf-bootstrap | 2 | 2 | 2 | 100% | 0 | 0 |

The earlier privileged host baseline accepted some direct stack reads that the strict checker rejected. The [privilege comparison](docs/privilege-comparison.md) records those cases. The checker keeps the scalar-return requirement at program exit.

The profiles job boots the pinned kernels in isolated QEMU guests and checks their reported releases before running the same comparison.

| Booted Linux kernel | Synthetic matches | Synthetic agreement | C fixture matches | C fixture agreement | False accepts |
| --- | ---: | ---: | ---: | ---: | ---: |
| 5.15.221 | 144/144 | 100% | 31/32 | 96.88% | 0 |
| 6.1.194 | 137/144 | 95.14% | 30/32 | 93.75% | 0 |
| 6.8.10 | 137/144 | 95.14% | 30/32 | 93.75% | 0 |

The 5.15 and 6.1 profiles omit the modeled v4 instruction additions, including long jumps and signed division. Linux 6.8 enables those instructions. BTF relocation uses the supplied target’s types on every profile. A version label alone does not identify the target’s BTF or distribution configuration. The [verification run](https://github.com/amritraj7237/bpfcheck/actions/runs/49196728820) contains the JSON reports, SARIF output and test logs.

## GitHub Actions

The composite action accepts a compiled BPF ELF object and outputs a SARIF file. The repository workflow publishes it as an artifact and checks that its fixture points to a C source line. GitHub Code Scanning ingestion also requires an eligible repository with Code Security enabled. When the feature is available, set the repository variable `BPFCHECK_UPLOAD_SARIF` to `true` to enable the included upload step.

## Limitations

The checker models the listed contexts and helper signatures for little-endian Linux targets. It follows direct BPF subprogram calls and independently checks supported global BTF prototypes. Function pointers, kernel functions, unmodeled global prototypes, other program types, and instructions outside the model report `UNSUPPORTED`. Verifier settings, attach types, privileges, and distribution kernel configuration can change a real verdict. An `ACCEPT` from bpfcheck is a prediction within its supported model. Use the actual kernel verdict for deployment.

## Contributing and references

Start with the [contribution guide](CONTRIBUTING.md). The [A2 project sheet](docs/bpfcheck-a2.pdf) summarizes the architecture and verification results.

- [Linux eBPF verifier](https://docs.kernel.org/bpf/verifier.html)
- [Linux 6.8 BPF instruction set](https://docs.kernel.org/6.8/bpf/standardization/instruction-set.html)
- [Linux BPF CO-RE](https://docs.kernel.org/bpf/libbpf/libbpf_overview.html)
- [cilium/ebpf](https://github.com/cilium/ebpf) and [libbpf-bootstrap](https://github.com/libbpf/libbpf-bootstrap)
- [PREVAIL](https://github.com/vbpf/prevail)

bpfcheck is licensed under Apache-2.0. The cilium/ebpf dependency is MIT-licensed.
