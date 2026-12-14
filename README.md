# bpfcheck

`bpfcheck` is an offline command-line checker for a small subset of eBPF socket filter programs. It reads an ELF object, checks its instructions, and explains where a supported rule failed. It runs on Windows or Linux using Go 1.25 or newer.

## Quick start

```text
go build .
go test ./...
```

On Windows PowerShell, run the included examples with the built executable.

```powershell
.\bpfcheck.exe .\testdata\valid.o
.\bpfcheck.exe .\testdata\uninitialized.o -explain
.\bpfcheck.exe -json .\testdata\bad-jump.o
.\bpfcheck.exe -disasm .\testdata\valid.o
```

On Linux, use `./bpfcheck` and forward slashes in the sample paths. The sample objects are included and can be regenerated with `go run ./testdata` from the repository root.

The second example reports the failed instruction and its execution path.

```text
demo: REJECT (R001) at instruction 0 — R2 is read before it is initialized
  path: [0]
```

## Checks and exit codes

| Rule | Checked condition |
| --- | --- |
| `R001` | A move or comparison reads an uninitialized register. |
| `R002` | An instruction writes to the frame pointer, `R10`. |
| `R010` | A jump targets a location outside the program or the second slot of a wide instruction. |
| `R011` | Execution falls off the end or reaches an exit without a scalar return in `R0`. |

`-prog NAME` selects one program from an ELF object. `-explain` adds the path when a verdict comes from execution. `-json` exposes the rule, instruction slot, reason, and any path. `-disasm` prints decoded instructions for inspection.

Exit code `0` means the selected programs passed the supported checks. Code `1` means a rule rejected a program. Code `2` means an unsupported program or an input or usage error. Disassembly mode exits `0` after printing the selected programs.

## Coverage

The checker supports socket filters using immediate and register moves, 64-bit immediate loads, forward `JA`, `JEQ`, and `JNE` jumps, and `EXIT`. Instruction numbers use 8-byte eBPF slots. The bundled ELF fixtures use one program each.

Stack and packet memory, maps, helpers, other program types, backward jumps, and kernel-version handling are outside this prototype. `ACCEPT` means the supported checks passed. Kernel acceptance requires a separate verifier run. The test suite covers the included ELF fixtures and selected instruction paths and does not load code into the kernel.

## License

Apache-2.0. ELF loading and instruction decoding use [cilium/ebpf](https://github.com/cilium/ebpf) under its MIT license.
