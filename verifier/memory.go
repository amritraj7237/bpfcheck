package verifier

import (
	"github.com/amritraj7237/bpfcheck/progtypes"
	"github.com/amritraj7237/bpfcheck/state"
	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
)

const (
	mapReadOnlyProgram  = 1 << 7
	mapWriteOnlyProgram = 1 << 8
)

func (c checker) memory(inst asm.Instruction, machine *state.Machine) *failure {
	class, mode := inst.OpCode.Class(), inst.OpCode.Mode()
	if mode == asm.AtomicMode {
		return c.atomic(inst, machine)
	}
	load := class == asm.LdXClass
	signed := mode == asm.MemSXMode
	if mode != asm.MemMode && (!load || !signed || !c.options.Profile.ISA4) {
		return unsupported("memory mode %s is outside the selected kernel profile", mode)
	}
	size := inst.OpCode.Size().Sizeof()
	if size <= 0 || size > 8 || (signed && size == 8) {
		return unsupported("invalid memory access size %d", size)
	}
	baseReg := inst.Dst
	if load {
		if fault := writable(inst.Dst); fault != nil {
			return fault
		}
		baseReg = inst.Src
	}
	base, fault := read(*machine, baseReg)
	if fault != nil {
		return fault
	}
	value := state.Constant(uint64(inst.Constant))
	if class == asm.StXClass {
		value, fault = read(*machine, inst.Src)
		if fault != nil {
			return fault
		}
	}
	minimum, maximum := base.Min+int64(inst.Offset), base.Max+int64(inst.Offset)
	switch base.Kind {
	case state.Stack:
		if minimum != maximum || minimum < -state.StackBytes || maximum+int64(size) > 0 || minimum%int64(size) != 0 {
			return deny("R003", "stack access at [%d,%d] with size %d is out of bounds or misaligned", minimum, maximum, size)
		}
		c.recordStack(machine, base.Frame, minimum)
		if load {
			var initialized, pointerBytes bool
			value, initialized, pointerBytes = machine.ReadStackAt(base.Frame, int(minimum), size)
			if !initialized && (!c.options.Privileged || c.options.Unprivileged || !c.options.Profile.PrivilegedStackReads) {
				return deny("R004", "stack bytes [%d,%d) are read before they are initialized", minimum, minimum+int64(size))
			}
			if pointerBytes {
				return deny("R012", "a partial stack read exposes bytes of a spilled pointer")
			}
		} else {
			if value.Kind == state.Stack && value.Frame > base.Frame {
				return deny("R012", "a subprogram cannot store its stack pointer into an older frame")
			}
			if _, numeric := value.Number(); !numeric && size != 8 {
				return deny("R012", "a pointer spill must occupy an aligned eight-byte stack slot")
			}
			if !machine.WriteStackAt(base.Frame, int(minimum), size, value) {
				return deny("R012", "partial write overlaps a spilled pointer")
			}
		}
	case state.MapValueOrNull:
		return deny("R005", "R%d may be NULL here; check the map lookup result before dereferencing it", baseReg)
	case state.MemoryOrNull:
		return deny("R008", "R%d may be NULL here; check it before dereferencing it", baseReg)
	case state.Memory:
		if minimum != maximum || minimum%int64(size) != 0 || minimum < 0 || maximum+int64(size) > int64(base.Size) || (!load && base.ReadOnly) {
			return deny("R008", "invalid %d-byte access to a %d-byte buffer at offset [%d,%d]", size, base.Size, minimum, maximum)
		}
		if load {
			value = state.MemoryScalar(size)
		} else if _, numeric := value.Number(); !numeric {
			return deny("R012", "storing R%d would expose a pointer in a memory buffer", inst.Src)
		}
	case state.MapValue:
		spec := c.maps[base.MapName]
		if !mapBounds(spec, minimum, maximum, size) ||
			(load && spec.Flags&mapWriteOnlyProgram != 0) || (!load && spec.Flags&mapReadOnlyProgram != 0) {
			return deny("R006", "map %q does not allow this %d-byte access at offset [%d,%d]", base.MapName, size, minimum, maximum)
		}
		if load {
			value = state.MemoryScalar(size)
		} else if _, numeric := value.Number(); !numeric {
			return deny("R012", "storing R%d would expose a pointer in map %q", inst.Src, base.MapName)
		}
	case state.Context:
		if minimum != maximum {
			return unsupported("%s context does not model this access at offset %d with size %d", c.program.Type, minimum, size)
		}
		if base.Min != 0 || base.Max != 0 {
			return deny("R016", "direct context access requires the unmodified context register")
		}
		var contextValue state.Reg
		if c.attached != nil {
			contextValue, fault = c.attachedRead(minimum, size, !load)
			if fault != nil {
				return fault
			}
		} else {
			var access progtypes.Access
			contextValue, access = c.options.Profile.ContextAccess(c.program.Type, minimum, size, !load, c.options.Unprivileged)
			switch access {
			case progtypes.Invalid:
				return deny("R016", "%s context does not allow a %d-byte access at offset %d", c.program.Type, size, minimum)
			case progtypes.Unmodeled:
				return unsupported("%s context does not model this access at offset %d with size %d", c.program.Type, minimum, size)
			}
		}
		if load {
			if contextValue.Kind == state.KernelObjectOrNull {
				machine.NextPointerID++
				contextValue.ID = machine.NextPointerID
			}
			value = contextValue
		} else if _, numeric := value.Number(); !numeric {
			return deny("R012", "a context store must use a scalar value")
		}
	case state.Packet, state.PacketEnd:
		if base.Kind != state.Packet || minimum < 0 || maximum+int64(size) > machine.PacketSafe {
			return deny("R009", "check data_end before accessing packet bytes [%d,%d)", minimum, maximum+int64(size))
		}
		if load {
			value = state.MemoryScalar(size)
		} else if c.program.Type == ebpf.CGroupSKB {
			return deny("R009", "cgroup socket buffer programs cannot write packet bytes directly")
		} else if _, numeric := value.Number(); !numeric {
			return deny("R012", "storing R%d would expose a pointer in the packet", inst.Src)
		}
	case state.KernelObject, state.KernelObjectOrNull:
		return unsupported("direct access through %s needs a modeled BTF field layout", base)
	default:
		return deny("R008", "R%d contains %s and cannot be used as a memory address", baseReg, base)
	}
	if load {
		if signed {
			number, ok := value.Number()
			if !ok {
				return deny("R008", "sign extension cannot operate on a pointer")
			}
			value = signExtend(number, uint(size*8), false)
		}
		machine.Registers[inst.Dst] = value
	}
	return nil
}

func mapBounds(spec *ebpf.MapSpec, minimum, maximum int64, size int) bool {
	return spec != nil && minimum >= 0 && maximum+int64(size) <= int64(spec.ValueSize)
}
