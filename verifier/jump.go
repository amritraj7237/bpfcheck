package verifier

import (
	"github.com/amritraj7237/bpfcheck/cfg"
	"github.com/amritraj7237/bpfcheck/domain"
	"github.com/amritraj7237/bpfcheck/progtypes"
	"github.com/amritraj7237/bpfcheck/state"
	"github.com/cilium/ebpf/asm"
)

func (c checker) jump(node cfg.Node, machine state.Machine) ([]work, string, *failure) {
	inst := node.Instruction
	op := inst.OpCode.JumpOp()
	word := inst.OpCode.Class() == asm.Jump32Class
	switch op {
	case asm.Exit:
		if inst.Dst != 0 || inst.Src != 0 || inst.Offset != 0 || inst.Constant != 0 {
			return nil, "", deny("R010", "exit uses reserved instruction fields")
		}
		if machine.Frame() != 0 {
			value, fault := read(machine, asm.R0)
			if fault != nil {
				return nil, "", fault
			}
			if value.Kind == state.Stack {
				return nil, "", deny("R012", "a subprogram cannot return a stack pointer to the caller")
			}
			if machine.Callback.Helper != 0 {
				return c.callbackReturn(node.Function, machine, value)
			}
			caller, resume := machine.Return(value)
			return []work{{index: resume, machine: caller}}, "return to caller", nil
		}
		if reference := machine.FirstReference(); reference != "" {
			return nil, "", deny("R015", "exit leaves an unreleased %s reference", reference)
		}
		value, numeric := machine.Registers[asm.R0].Number()
		if !numeric {
			return nil, "", deny("R011", "R0 must contain a scalar return value at exit")
		}
		if node.Function == 0 {
			if c.lsmReturn {
				minimum, maximum := int64(-4095), int64(0)
				switch c.program.AttachTo {
				case "xfrm_state_pol_flow_match", "audit_rule_known", "inode_xattr_skipcap":
					minimum, maximum = 0, 1
				}
				if value.SMin < minimum || value.SMax > maximum {
					return nil, "", deny("R011", "LSM hook %s requires R0 in [%d,%d] at exit", c.program.AttachTo, minimum, maximum)
				}
			}
			if limit, limited := progtypes.ReturnLimit(c.program.Type, c.program.AttachType); limited && (value.SMin < 0 || value.SMax > limit) {
				return nil, "", deny("R011", "%s requires R0 to be in [0,%d] at exit", c.program.Type, limit)
			}
		}
		return nil, "", nil
	case asm.Call:
		if inst.OpCode.Source() == asm.RegSource {
			return nil, "", unsupported("register-indirect callx is outside the selected Linux profiles")
		}
		if node.CallTarget >= 0 {
			return c.subprogram(node, machine)
		}
		if inst.IsKfuncCall() {
			fault := callKfunc(c.kfuncs[node.PC], &machine)
			return []work{{index: node.Next, machine: machine}}, "call " + c.kfuncs[node.PC].name, fault
		}
		if inst.IsBuiltinCall() {
			helper := asm.BuiltinFunc(inst.Constant)
			switch helper {
			case asm.FnLoop, asm.FnForEachMapElem, asm.FnTimerSetCallback, asm.FnFindVma, asm.FnUserRingbufDrain:
				return c.callback(node, machine, helper)
			}
		}
		effect, fault := c.call(inst, &machine)
		return []work{{index: node.Next, machine: machine}}, effect, fault
	case asm.Ja:
		if word && !c.options.Profile.ISA4 {
			return nil, "", deny("R010", "32-bit jump offsets are outside the selected %s profile", c.options.Profile.Version)
		}
		if inst.Dst != 0 || inst.Src != 0 || (!word && inst.Constant != 0) || (word && inst.Offset != 0) {
			return nil, "", deny("R010", "unconditional jump uses reserved instruction fields")
		}
		return []work{{index: node.Target, machine: machine}}, "", nil
	case asm.JEq, asm.JNE, asm.JGT, asm.JGE, asm.JLT, asm.JLE, asm.JSet, asm.JSGT, asm.JSGE, asm.JSLT, asm.JSLE:
	case asm.JCOND:
		return nil, "", unsupported("conditional may_goto instructions require a kernel newer than the selected profiles")
	default:
		return nil, "", unsupported("jump opcode %s is outside the modeled instruction set", inst.OpCode)
	}
	left, fault := read(machine, inst.Dst)
	if fault != nil {
		return nil, "", fault
	}
	right, fault := source(inst, machine)
	if fault != nil {
		return nil, "", fault
	}
	var next []work
	leftNumeric, hasLeftNumber := left.Number()
	rightNumeric, hasRightNumber := right.Number()
	for _, branch := range [2]bool{false, true} {
		var possible bool
		path := machine
		if hasLeftNumber && hasRightNumber {
			if inst.OpCode.Source() == asm.RegSource && inst.Src == inst.Dst && op != asm.JSet {
				possible = branch == selfComparison(op)
			} else {
				var a, b domain.Scalar
				a, b, possible = domain.Refine(leftNumeric, rightNumeric, op, word, branch)
				path.Registers[inst.Dst] = state.Value(a)
				if inst.OpCode.Source() == asm.RegSource && inst.Dst != inst.Src {
					path.Registers[inst.Src] = state.Value(b)
				}
			}
		} else {
			if word {
				return nil, "", deny("R008", "32-bit comparisons do not preserve pointer values")
			}
			possible, fault = comparePointers(&path, left, right, op, branch)
			if fault != nil {
				return nil, "", fault
			}
		}
		if possible {
			index := node.Next
			if branch {
				index = node.Target
			}
			next = append(next, work{index: index, machine: path})
		}
	}
	return next, "", nil
}

func selfComparison(op asm.JumpOp) bool {
	return op == asm.JEq || op == asm.JGE || op == asm.JLE || op == asm.JSGE || op == asm.JSLE
}

func comparePointers(machine *state.Machine, left, right state.Reg, op asm.JumpOp, taken bool) (bool, *failure) {
	if left.Kind == state.PacketEnd && right.Kind == state.Packet {
		left, right = right, left
		switch op {
		case asm.JGT:
			op = asm.JLT
		case asm.JGE:
			op = asm.JLE
		case asm.JLT:
			op = asm.JGT
		case asm.JLE:
			op = asm.JGE
		}
	}
	if left.Kind == state.Packet && right.Kind == state.PacketEnd {
		switch op {
		case asm.JEq, asm.JLE, asm.JLT:
			if taken {
				length := left.Min
				if op == asm.JLT {
					length++
				}
				machine.PacketSafe = max(length, machine.PacketSafe)
			}
		case asm.JNE, asm.JGE, asm.JGT:
			if !taken {
				length := left.Min
				if op == asm.JGE {
					length++
				}
				machine.PacketSafe = max(length, machine.PacketSafe)
			}
		default:
			return false, deny("R008", "packet bounds use unsigned comparisons with data_end")
		}
		return true, nil
	}
	if number, ok := left.Number(); ok && number.UMax == 0 {
		left, right = right, left
	}
	if number, ok := right.Number(); ok && number.UMax == 0 && (op == asm.JEq || op == asm.JNE) {
		isNull := taken == (op == asm.JEq)
		if left.Kind == state.MapValueOrNull || left.Kind == state.MemoryOrNull || left.Kind == state.KernelObjectOrNull {
			machine.RefineNull(left.ID, isNull)
			return true, nil
		}
		if left.Kind == state.MapValue || left.Kind == state.Map || left.Kind == state.Memory || left.Kind == state.KernelObject {
			return !isNull, nil
		}
	}
	return false, deny("R008", "cannot compare %s and %s using %s", left, right, op)
}
