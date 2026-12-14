package main

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
)

func TestExamples(t *testing.T) {
	for _, test := range []struct {
		file, verdict, rule string
		code                int
	}{
		{"valid.o", accepted, "", 0},
		{"uninitialized.o", rejected, "R001", 1},
		{"bad-jump.o", rejected, "R010", 1},
	} {
		t.Run(test.file, func(t *testing.T) {
			var out, errOut bytes.Buffer
			code := run([]string{filepath.Join("testdata", test.file), "-json", "-prog", "demo"}, &out, &errOut)
			if code != test.code || errOut.Len() > 0 {
				t.Fatalf("exit %d, stderr %q, stdout %q", code, errOut.String(), out.String())
			}
			var results []result
			if err := json.Unmarshal(out.Bytes(), &results); err != nil {
				t.Fatal(err)
			}
			if len(results) != 1 || results[0].Program != "demo" || results[0].Verdict != test.verdict || results[0].Rule != test.rule {
				t.Fatalf("unexpected results: %+v", results)
			}
		})
	}
}

func TestCheckInstructionPaths(t *testing.T) {
	for _, test := range []struct {
		name, verdict, rule string
		code                asm.Instructions
		path                []int
	}{
		{"read-only register", rejected, "R002", asm.Instructions{asm.Mov.Imm(asm.R10, 0), asm.Return()}, []int{0}},
		{"missing exit", rejected, "R011", asm.Instructions{asm.Mov.Imm(asm.R0, 0)}, []int{0}},
		{"pointer returned", rejected, "R011", asm.Instructions{asm.Mov.Reg(asm.R0, asm.R1), asm.Return()}, []int{0, 1}},
		{"unsupported helper", unsupported, "", asm.Instructions{asm.FnKtimeGetNs.Call(), asm.Return()}, nil},
		{"jump into wide immediate", rejected, "R010", asm.Instructions{{OpCode: asm.Ja.Op(asm.ImmSource), Offset: 1}, asm.LoadImm(asm.R0, 17, asm.DWord), asm.Return()}, nil},
		{"forward branch", accepted, "", asm.Instructions{asm.LoadImm(asm.R0, 17, asm.DWord), {OpCode: asm.JEq.Op(asm.ImmSource), Dst: asm.R0, Constant: 17, Offset: 1}, asm.Mov.Reg(asm.R0, asm.R2), asm.Return()}, []int{0, 2, 4}},
	} {
		t.Run(test.name, func(t *testing.T) {
			verdict := check("demo", &ebpf.ProgramSpec{Type: ebpf.SocketFilter, Instructions: test.code})
			if verdict.Verdict != test.verdict || verdict.Rule != test.rule || !slices.Equal(verdict.Path, test.path) {
				t.Fatalf("unexpected result: %+v", verdict)
			}
		})
	}
}

func TestMissingProgram(t *testing.T) {
	var out, errOut bytes.Buffer
	code := run([]string{"-prog", "missing", filepath.Join("testdata", "valid.o")}, &out, &errOut)
	if code != 2 || !strings.Contains(errOut.String(), `program "missing" was not found`) {
		t.Fatalf("exit %d, stderr %q, stdout %q", code, errOut.String(), out.String())
	}
}
