package verifier

import (
	"github.com/amritraj7237/bpfcheck/state"
	"github.com/cilium/ebpf/asm"
)

func (c checker) atomic(inst asm.Instruction, machine *state.Machine) *failure {
	size := inst.OpCode.Size().Sizeof()
	if inst.OpCode.Class() != asm.StXClass || (size != 4 && size != 8) {
		return unsupported("atomic mode needs a word or double-word read-modify-write instruction in this profile")
	}
	var fetch asm.Register
	var returnsOld bool
	switch op := inst.OpCode.AtomicOp(); op {
	case asm.AddAtomic, asm.AndAtomic, asm.OrAtomic, asm.XorAtomic:
	case asm.FetchAdd, asm.FetchAnd, asm.FetchOr, asm.FetchXor, asm.Xchg:
		fetch, returnsOld = inst.Src, true
	case asm.CmpXchg:
		fetch, returnsOld = asm.R0, true
		if fault := atomicScalar(*machine, asm.R0); fault != nil {
			return fault
		}
	default:
		return unsupported("atomic operation %s is outside the selected Linux profiles", op)
	}
	if returnsOld {
		if fault := writable(fetch); fault != nil {
			return fault
		}
	}
	if fault := atomicScalar(*machine, inst.Src); fault != nil {
		return fault
	}
	base, fault := read(*machine, inst.Dst)
	if fault != nil {
		return fault
	}
	start := base.Min + int64(inst.Offset)
	if base.Min != base.Max || start%int64(size) != 0 {
		return deny("R008", "atomic access needs a fixed aligned address")
	}
	old := state.MemoryScalar(size)
	switch base.Kind {
	case state.Stack:
		if start < -state.StackBytes || start+int64(size) > 0 {
			return deny("R003", "atomic stack access is out of bounds")
		}
		c.recordStack(machine, base.Frame, start)
		contents, initialized, pointerBytes := machine.ReadStackAt(base.Frame, int(start), size)
		if pointerBytes || (initialized && !scalarRegister(contents)) {
			return deny("R012", "atomic access would overwrite a spilled pointer")
		}
		if !initialized && (!c.options.Privileged || c.options.Unprivileged || !c.options.Profile.PrivilegedStackReads) {
			return deny("R004", "atomic operation reads uninitialized stack bytes")
		}
		if initialized {
			old = contents
		}
		// The kernel verifies both accesses and clears the stored scalar facts
		// after the write. A fetch still observes the preceding value.
		if !machine.WriteStackAt(base.Frame, int(start), size, state.MemoryScalar(size)) {
			return deny("R012", "atomic access would overwrite a spilled pointer")
		}
	case state.MapValue:
		spec := c.maps[base.MapName]
		if !mapBounds(spec, start, start, size) || spec.Flags&(mapReadOnlyProgram|mapWriteOnlyProgram) != 0 {
			return deny("R006", "atomic access requires a readable, writable map value range")
		}
	case state.Packet, state.PacketEnd, state.Context:
		return deny("R008", "atomic stores into %s are prohibited", base)
	default:
		return unsupported("atomic access through %s needs a modeled memory type", base)
	}
	if returnsOld {
		machine.Registers[fetch] = old
	}
	return nil
}

func atomicScalar(machine state.Machine, register asm.Register) *failure {
	value, fault := read(machine, register)
	if fault != nil {
		return fault
	}
	if _, numeric := value.Number(); !numeric {
		return deny("R012", "atomic scalar operand R%d contains a pointer", register)
	}
	return nil
}
