package main

import (
	"fmt"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
)

const (
	accepted     = "ACCEPT"
	rejected     = "REJECT"
	unsupported  = "UNSUPPORTED"
	maxSlots     = 4096
	bytesPerSlot = 8
)

type result struct {
	Program string `json:"program"`
	Verdict string `json:"verdict"`
	Rule    string `json:"rule,omitempty"`
	PC      *int   `json:"instruction,omitempty"`
	Reason  string `json:"reason"`
	Path    []int  `json:"path,omitempty"`
}

type registerKind uint8

const (
	uninitialized registerKind = iota
	scalar
	pointer
)

type register struct {
	kind  registerKind
	value uint64
}

type instruction struct {
	asm.Instruction
	pc     int
	nextPC int
	target int
}

func check(name string, program *ebpf.ProgramSpec) result {
	if program.Type != ebpf.SocketFilter {
		return result{Program: name, Verdict: unsupported, Reason: "this version checks socket filter programs"}
	}
	if len(program.Instructions) == 0 {
		return result{Program: name, Verdict: rejected, Rule: "R011", Reason: "program has no instructions"}
	}
	if program.Instructions.Size()/bytesPerSlot > maxSlots {
		return result{Program: name, Verdict: unsupported, Reason: "program exceeds the 4096-slot limit"}
	}

	code := make([]instruction, 0, len(program.Instructions))
	byPC := make(map[int]int, len(program.Instructions))
	pc := 0
	for _, inst := range program.Instructions {
		byPC[pc] = len(code)
		next := pc + int(inst.Size()/bytesPerSlot)
		code = append(code, instruction{Instruction: inst, pc: pc, nextPC: next})
		pc = next
	}
	for i := range code {
		inst := &code[i]
		status, rule, reason := validateInstruction(inst, byPC)
		if status != "" {
			return at(name, status, rule, reason, inst.pc, nil)
		}
	}

	var registers [11]register
	registers[asm.R1].kind = pointer
	registers[asm.R10].kind = pointer
	var path []int
	for pc = 0; ; {
		i, present := byPC[pc]
		if !present {
			return at(name, rejected, "R011", "execution reaches the end without an exit instruction", path[len(path)-1], path)
		}
		inst := code[i]
		path = append(path, pc)
		pc = inst.nextPC
		switch inst.OpCode.JumpOp() {
		case asm.Exit:
			if registers[asm.R0].kind != scalar {
				return at(name, rejected, "R011", "R0 must contain a scalar return value at exit", inst.pc, path)
			}
			return result{Program: name, Verdict: accepted, Reason: "all supported checks passed", Path: path}
		case asm.Ja:
			pc = inst.target
		case asm.JEq, asm.JNE:
			left := registers[inst.Dst]
			right := operand(inst, registers)
			if left.kind == uninitialized || right.kind == uninitialized {
				return at(name, rejected, "R001", "comparison reads an uninitialized register", inst.pc, path)
			}
			if left.kind != scalar || right.kind != scalar {
				return at(name, unsupported, "", "pointer comparisons are outside the supported instruction subset", inst.pc, path)
			}
			equal := left.value == right.value
			if inst.OpCode.Class() == asm.Jump32Class {
				equal = uint32(left.value) == uint32(right.value)
			}
			if (inst.OpCode.JumpOp() == asm.JEq) == equal {
				pc = inst.target
			}
		default:
			if inst.Dst == asm.R10 {
				return at(name, rejected, "R002", "R10 is the read-only frame pointer", inst.pc, path)
			}
			value := operand(inst, registers)
			if value.kind == uninitialized {
				return at(name, rejected, "R001", fmt.Sprintf("R%d is read before it is initialized", inst.Src), inst.pc, path)
			}
			if inst.OpCode.Class() == asm.ALUClass {
				if value.kind != scalar {
					return at(name, unsupported, "", "32-bit moves of pointers are outside the supported instruction subset", inst.pc, path)
				}
				value.value = uint64(uint32(value.value))
			}
			registers[inst.Dst] = value
		}
	}
}

func validateInstruction(inst *instruction, byPC map[int]int) (status, rule, reason string) {
	if inst.Dst > asm.R10 || inst.Src > asm.R10 {
		return unsupported, "", "instruction names an invalid register"
	}
	op := inst.OpCode
	switch op.JumpOp() {
	case asm.Exit:
		if op.Class() == asm.JumpClass && op.Source() == asm.ImmSource && inst.Dst == 0 && inst.Src == 0 && inst.Offset == 0 && inst.Constant == 0 {
			return "", "", ""
		}
	case asm.Ja, asm.JEq, asm.JNE:
		if !validJumpEncoding(inst) {
			break
		}
		inst.target = inst.nextPC + int(inst.Offset)
		if _, present := byPC[inst.target]; !present {
			return rejected, "R010", fmt.Sprintf("jump target %d is not an instruction boundary in this program", inst.target)
		}
		if inst.target <= inst.pc {
			return unsupported, "", "backward jumps are outside the supported instruction subset"
		}
		return "", "", ""
	default:
		if op.IsDWordLoad() && inst.Src == 0 && inst.Offset == 0 && inst.Reference() == "" {
			return "", "", ""
		}
		if op.ALUOp() == asm.Mov && inst.Offset == 0 && ((op.Source() == asm.ImmSource && inst.Src == 0) || (op.Source() == asm.RegSource && inst.Constant == 0)) {
			return "", "", ""
		}
	}
	return unsupported, "", fmt.Sprintf("instruction %s is outside the supported instruction subset", op)
}

func validJumpEncoding(inst *instruction) bool {
	op := inst.OpCode
	if op.JumpOp() == asm.Ja {
		return op.Class() == asm.JumpClass && op.Source() == asm.ImmSource && inst.Dst == 0 && inst.Src == 0 && inst.Constant == 0
	}
	return (op.Source() == asm.ImmSource && inst.Src == 0) || (op.Source() == asm.RegSource && inst.Constant == 0)
}

func operand(inst instruction, registers [11]register) register {
	if !inst.OpCode.IsDWordLoad() && inst.OpCode.Source() == asm.RegSource {
		return registers[inst.Src]
	}
	return register{kind: scalar, value: uint64(inst.Constant)}
}

func at(name, verdict, rule, reason string, pc int, path []int) result {
	return result{Program: name, Verdict: verdict, Rule: rule, PC: &pc, Reason: reason, Path: path}
}
