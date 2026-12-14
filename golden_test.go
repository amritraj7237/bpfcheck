package main

import (
	"bytes"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/amritraj7237/bpfcheck/command"
	"github.com/amritraj7237/bpfcheck/internal/fixtures"
	"github.com/amritraj7237/bpfcheck/loader"
	"github.com/amritraj7237/bpfcheck/verifier"
	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
)

var updateGolden = flag.Bool("update", false, "update the expected results of the golden fixtures")

func TestCORE(t *testing.T) {
	path := os.Getenv("BPFCHECK_TARGET_BTF")
	if path == "" {
		t.Skip("set BPFCHECK_TARGET_BTF to a Linux vmlinux BTF file to exercise CO-RE")
	}
	clang := clangForTest(t)
	object := filepath.Join(t.TempDir(), "core.o")
	if err := fixtures.Compile(t.Context(), clang, "testdata/core/context.c", object); err != nil {
		t.Fatal(err)
	}
	collection, err := loader.Load(object)
	if err != nil {
		t.Fatal(err)
	}
	program := collection.Programs["read_context"]
	if program == nil {
		t.Fatal("CO-RE test program missing")
	}
	if _, err := loader.Relocate(collection, program, nil); err == nil {
		t.Fatal("expected a target BTF requirement for this program")
	}
	target, err := btf.LoadSpec(path)
	if err != nil {
		t.Fatal(err)
	}
	relocated, err := loader.Relocate(collection, program, target)
	if err != nil {
		t.Fatal(err)
	}
	result := verifier.Check("read_context", relocated, collection.Maps, verifier.Options{})
	if result.Verdict != verifier.Accept {
		t.Fatalf("unexpected CO-RE result: %+v", result)
	}
}

func clangForTest(t *testing.T) string {
	t.Helper()
	clang, err := fixtures.Clang()
	if err != nil {
		if os.Getenv("BPFCHECK_REQUIRE_CLANG") == "1" {
			t.Fatal(err)
		}
		t.Skip("Clang with a BPF backend is required for the C fixtures")
	}
	return clang
}

func TestGolden(t *testing.T) {
	clang := clangForTest(t)
	sources, err := filepath.Glob("testdata/c/*.c")
	if err != nil || len(sources) < 30 {
		t.Fatalf("expected at least 30 C fixtures, got %d: %v", len(sources), err)
	}
	for _, source := range sources {
		name := strings.TrimSuffix(filepath.Base(source), ".c")
		t.Run(name, func(t *testing.T) {
			object := filepath.Join(t.TempDir(), name+".o")
			if err := fixtures.Compile(t.Context(), clang, source, object); err != nil {
				t.Fatal(err)
			}
			collection, err := loader.Load(object)
			if err != nil {
				t.Fatal(err)
			}
			if name == "helper_calls" || name == "program_contexts" || name == "kfunc_calls" || name == "callback_calls" || name == "attach_contexts" {
				checkCollectionGolden(t, collection, name)
				return
			}
			program := collection.Programs[name]
			if program == nil {
				t.Fatalf("program %q is missing from %s", name, object)
			}
			// Direct subprogram calls require BPF loading privileges on Linux.
			unprivileged := !slices.ContainsFunc(program.Instructions, func(inst asm.Instruction) bool { return inst.IsFunctionReference() })
			result := verifier.Check(name, program, collection.Maps, verifier.Options{Trace: true, Unprivileged: unprivileged})
			var output strings.Builder
			fmt.Fprint(&output, result.Verdict)
			if result.Rule != "" {
				fmt.Fprintf(&output, " %s", result.Rule)
			}
			fmt.Fprintf(&output, "\n%s\n", result.Reason)
			golden := filepath.Join("testdata", "golden", name+".txt")
			if *updateGolden {
				if err := os.WriteFile(golden, []byte(output.String()), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			expected, err := os.ReadFile(golden)
			if err != nil {
				t.Fatal(err)
			}
			if want := strings.ReplaceAll(string(expected), "\r\n", "\n"); output.String() != want {
				t.Fatalf("got:\n%swant:\n%s\nresult: %+v", output.String(), want, result)
			}
		})
	}
}

func checkCollectionGolden(t *testing.T, collection *ebpf.CollectionSpec, fixture string) {
	t.Helper()
	options := verifier.Options{ObjectBTF: collection.Types}
	if fixture == "kfunc_calls" || fixture == "attach_contexts" {
		path := os.Getenv("BPFCHECK_TARGET_BTF")
		if path == "" {
			path = "/sys/kernel/btf/vmlinux"
		}
		var err error
		options.TargetBTF, err = btf.LoadSpec(path)
		if err != nil {
			if os.Getenv("BPFCHECK_REQUIRE_CLANG") == "1" {
				t.Fatal(err)
			}
			t.Skipf("target BTF is required for the kfunc fixtures: %v", err)
		}
	}
	var output strings.Builder
	for _, name := range loader.Names(collection, "") {
		result := verifier.Check(name, collection.Programs[name], collection.Maps, options)
		fmt.Fprintf(&output, "%s: %s", name, result.Verdict)
		if result.Rule != "" {
			fmt.Fprintf(&output, " %s", result.Rule)
		}
		output.WriteByte('\n')
	}
	path := filepath.Join("testdata", "golden", fixture+".txt")
	if *updateGolden {
		if err := os.WriteFile(path, []byte(output.String()), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	expected, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if want := strings.ReplaceAll(string(expected), "\r\n", "\n"); output.String() != want {
		t.Fatalf("got:\n%swant:\n%s", output.String(), want)
	}
}

var instructionLine = regexp.MustCompile(`(?m)^\s*[0-9a-fA-F]+:\s*((?:[0-9a-fA-F]{2}(?:[ \t]+|[0-9a-fA-F]{2}))+)`)
var byteField = regexp.MustCompile("^[0-9a-fA-F]+$")

func disassemblyBytes(text []byte) string {
	var result strings.Builder
	for _, match := range instructionLine.FindAllSubmatch(text, -1) {
		for _, field := range strings.Fields(string(match[1])) {
			if len(field)%2 != 0 || !byteField.MatchString(field) {
				break
			}
			result.WriteString(strings.ToLower(field))
		}
	}
	return result.String()
}

func TestDisassemblyLLVM(t *testing.T) {
	clang := clangForTest(t)
	objdump := os.Getenv("BPFCHECK_OBJDUMP")
	if objdump == "" {
		objdump = "llvm-objdump"
	}
	objdump, err := exec.LookPath(objdump)
	if err != nil {
		if os.Getenv("BPFCHECK_REQUIRE_CLANG") == "1" {
			t.Fatal(err)
		}
		t.Skip("llvm-objdump is required for disassembly comparison")
	}
	names := []string{"good_r001", "good_r002", "good_r003", "good_r004", "good_r008", "good_r009", "good_r010", "good_r011", "good_r012", "good_bounded_loop"}
	for _, name := range names {
		t.Run(name, func(t *testing.T) {
			object := filepath.Join(t.TempDir(), name+".o")
			if err := fixtures.Compile(t.Context(), clang, "testdata/c/"+name+".c", object); err != nil {
				t.Fatal(err)
			}
			llvm, err := exec.CommandContext(t.Context(), objdump, "-d", object).CombinedOutput()
			if err != nil {
				t.Fatalf("llvm-objdump: %v\n%s", err, llvm)
			}
			var ours, diagnostics bytes.Buffer
			if code := command.Run([]string{"-disasm", object}, &ours, &diagnostics); code != 0 {
				t.Fatalf("bpfcheck exited %d: %s", code, &diagnostics)
			}
			expected, actual := disassemblyBytes(llvm), disassemblyBytes(ours.Bytes())
			if expected == "" || expected != actual {
				t.Fatalf("instruction bytes do not match:\nllvm-objdump:\n%s\nbpfcheck:\n%s", llvm, &ours)
			}
		})
	}
}
