package verifier_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/amritraj7237/bpfcheck/verifier"
	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
)

func TestTailCallsAccountForEarlierFrames(t *testing.T) {
	for _, test := range []struct {
		depth int16
		rule  string
	}{{depth: 224}, {depth: 256, rule: "R013"}} {
		program := &ebpf.ProgramSpec{Type: ebpf.XDP, Instructions: asm.Instructions{
			asm.Mov.Imm(asm.R0, 0),
			asm.StoreMem(asm.R10, -test.depth, asm.R0, asm.DWord),
			asm.Call.Label("callee"), asm.Return(),
			asm.LoadMapPtr(asm.R2, 0).WithReference("dispatch").WithSymbol("callee"),
			asm.Mov.Imm(asm.R3, 0), asm.FnTailCall.Call(),
			asm.Mov.Imm(asm.R0, 2), asm.Return(),
		}}
		maps := map[string]*ebpf.MapSpec{"dispatch": {Type: ebpf.ProgramArray, KeySize: 4, ValueSize: 4, MaxEntries: 1}}
		result := verifier.Check("tail_from_subprogram", program, maps, verifier.Options{})
		if result.Rule != test.rule || (test.rule == "" && result.Verdict != verifier.Accept) {
			t.Fatalf("depth %d: expected rule %q, got %+v", test.depth, test.rule, result)
		}
	}
}

func TestSubprogramCarriesCallerStackAndPreservesRegisters(t *testing.T) {
	program := &ebpf.ProgramSpec{Type: ebpf.SocketFilter, Instructions: asm.Instructions{
		asm.Mov.Imm(asm.R6, 1),
		asm.Mov.Reg(asm.R1, asm.R10),
		asm.Add.Imm(asm.R1, -8),
		asm.Call.Label("fill"),
		asm.JNE.Imm(asm.R6, 1, "invalid"),
		asm.LoadMem(asm.R0, asm.R10, -8, asm.DWord),
		asm.JNE.Imm(asm.R0, 42, "invalid"),
		asm.Return(),
		asm.Mov.Reg(asm.R0, asm.R1).WithSymbol("invalid"),
		asm.Return(),
		asm.Mov.Imm(asm.R6, 9).WithSymbol("fill"),
		asm.Mov.Imm(asm.R2, 42),
		asm.StoreMem(asm.R1, 0, asm.R2, asm.DWord),
		asm.Mov.Imm(asm.R0, 0),
		asm.Return(),
	}}
	result := verifier.Check("frames", program, nil, verifier.Options{})
	if result.Verdict != verifier.Accept {
		t.Fatalf("expected callee's caller-stack write and the saved R6 to survive: %+v", result)
	}
}

func TestSubprogramLimits(t *testing.T) {
	for _, test := range []struct {
		name      string
		frames    int
		stack     int16
		recursion bool
		wantRule  string
	}{
		{name: "eight frames", frames: 8},
		{name: "nine frames", frames: 9, wantRule: "R013"},
		{name: "at stack limit", frames: 2, stack: -256},
		{name: "rounded stack above limit", frames: 2, stack: -264, wantRule: "R013"},
		{name: "recursion", frames: 2, recursion: true, wantRule: "R013"},
	} {
		t.Run(test.name, func(t *testing.T) {
			var instructions asm.Instructions
			for frame := range test.frames {
				label := fmt.Sprintf("frame_%d", frame)
				instructions = append(instructions, asm.Mov.Imm(asm.R0, 0).WithSymbol(label))
				if test.stack != 0 {
					instructions = append(instructions, asm.StoreMem(asm.R10, test.stack, asm.R0, asm.DWord))
				}
				if frame+1 < test.frames {
					instructions = append(instructions, asm.Call.Label(fmt.Sprintf("frame_%d", frame+1)))
				} else if test.recursion {
					instructions = append(instructions, asm.Call.Label(label))
				}
				instructions = append(instructions, asm.Return())
			}
			result := verifier.Check(test.name, &ebpf.ProgramSpec{Type: ebpf.SocketFilter, Instructions: instructions}, nil, verifier.Options{})
			if result.Rule != test.wantRule || (test.wantRule == "" && result.Verdict != verifier.Accept) {
				t.Fatalf("expected rule %q: %+v", test.wantRule, result)
			}
		})
	}
}

func TestGlobalBTFMemory(t *testing.T) {
	u32 := &btf.Int{Name: "unsigned int", Size: 4}
	callee := &btf.Func{Name: "load", Linkage: btf.GlobalFunc, Type: &btf.FuncProto{
		Return: u32, Params: []btf.FuncParam{{Name: "value", Type: &btf.Pointer{Target: u32}}},
	}}
	instructions := asm.Instructions{
		asm.StoreImm(asm.R10, -4, 10, asm.Word),
		asm.Mov.Reg(asm.R1, asm.R10),
		asm.Add.Imm(asm.R1, -4),
		asm.Call.Label("load"),
		asm.Return(),
		btf.WithFuncMetadata(asm.JEq.Imm(asm.R1, 0, "null").WithSymbol("load"), callee),
		asm.LoadMem(asm.R0, asm.R1, 0, asm.Word),
		asm.Return(),
		asm.Mov.Imm(asm.R0, 0).WithSymbol("null"),
		asm.Return(),
	}
	program := &ebpf.ProgramSpec{Type: ebpf.SocketFilter, Instructions: instructions}
	if result := verifier.Check("memory", program, nil, verifier.Options{}); result.Verdict != verifier.Accept {
		t.Fatalf("expected a checked nullable BTF argument: %+v", result)
	}
	instructions[2] = asm.Add.Imm(asm.R1, -2)
	if result := verifier.Check("memory", program, nil, verifier.Options{}); result.Rule != "R014" || !strings.Contains(result.Reason, "load") {
		t.Fatalf("expected R014 for a buffer shorter than its BTF type: %+v", result)
	}
}
