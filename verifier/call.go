package verifier

import (
	"fmt"

	"github.com/amritraj7237/bpfcheck/domain"
	"github.com/amritraj7237/bpfcheck/helpers"
	"github.com/amritraj7237/bpfcheck/progtypes"
	"github.com/amritraj7237/bpfcheck/state"
	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
)

func (c checker) call(inst asm.Instruction, machine *state.Machine) (string, *failure) {
	if !inst.IsBuiltinCall() {
		return "", unsupported("kernel function and subprogram calls require additional type information")
	}
	helper := asm.BuiltinFunc(inst.Constant)
	signature, ok := helpers.Lookup(helper)
	if !ok {
		return "", unsupported("helper %s is outside the modeled signatures", helper)
	}
	if !progtypes.HelperAvailable(c.program.Type, helper) {
		return "", deny("R007", "helper %s is unavailable for %s programs", helper, c.program.Type)
	}
	if signature.GPLOnly && !gplCompatible(c.program.License) {
		return "", deny("R007", "helper %s requires a GPL-compatible BPF program license", helper)
	}
	var mapSpec *ebpf.MapSpec
	var mapName string
	for index, requirement := range signature.Arguments {
		reg := asm.Register(index + 1)
		arg, fault := read(*machine, reg)
		if fault != nil {
			return "", fault
		}
		switch requirement {
		case helpers.Map:
			mapName = arg.MapName
			mapSpec = c.maps[mapName]
			if arg.Kind != state.Map || mapSpec == nil {
				return "", deny("R007", "%s expects a map reference in R%d", helper, reg)
			}
			switch mapSpec.Type {
			case ebpf.Hash, ebpf.Array, ebpf.PerCPUHash, ebpf.PerCPUArray, ebpf.LRUHash, ebpf.LRUCPUHash, ebpf.LPMTrie:
			default:
				return "", unsupported("%s is not modeled for map type %s", helper, mapSpec.Type)
			}
		case helpers.Key, helpers.Value:
			size := int(mapSpec.KeySize)
			if requirement == helpers.Value {
				size = int(mapSpec.ValueSize)
			}
			if fault := c.helperMemory(*machine, arg, size); fault != nil {
				return "", fault
			}
		case helpers.Scalar:
			if _, number := arg.Number(); !number {
				return "", deny("R007", "%s expects a scalar in R%d", helper, reg)
			}
		case helpers.Format:
			size, initialized := machine.Registers[asm.R2].Number()
			if !initialized || size.UMin == 0 || size.UMin != size.UMax || size.UMax > state.StackBytes {
				return "", deny("R007", "%s expects a positive constant format size in R2", helper)
			}
			if fault := c.helperMemory(*machine, arg, int(size.UMax)); fault != nil {
				return "", fault
			}
		}
	}
	if signature.MapResult {
		machine.NextPointerID++
		machine.SetReturn(state.Reg{Kind: state.MapValueOrNull, MapName: mapName, ID: machine.NextPointerID})
	} else {
		machine.SetReturn(state.Value(domain.Unknown()))
	}
	if c.options.Trace {
		return fmt.Sprintf("R0 = %s; R1–R5 clobbered", machine.Registers[asm.R0]), nil
	}
	return "", nil
}

func (c checker) helperMemory(machine state.Machine, value state.Reg, size int) *failure {
	if size <= 0 {
		return deny("R007", "helper memory size must be positive")
	}
	switch value.Kind {
	case state.Stack:
		if value.Min != value.Max || value.Min < -state.StackBytes || value.Max+int64(size) > 0 {
			return deny("R007", "helper argument points outside the initialized stack range")
		}
		c.recordStack(&machine, value.Frame, value.Min)
		for from := 0; from < size; {
			offset := int(value.Min) + from
			width := min(size-from, 8-((state.StackBytes+offset)%8))
			contents, initialized, pointerBytes := machine.ReadStackAt(value.Frame, offset, width)
			if !initialized {
				return deny("R007", "helper reads uninitialized stack bytes")
			}
			_, numeric := contents.Number()
			if c.options.Unprivileged && (pointerBytes || !numeric) {
				return deny("R012", "helper would expose a pointer stored in the stack")
			}
			from += width
		}
	case state.MapValue:
		spec := c.maps[value.MapName]
		if !mapBounds(spec, value.Min, value.Max, size) || spec.Flags&mapWriteOnlyProgram != 0 {
			return deny("R007", "helper argument exceeds readable map value bounds")
		}
	case state.Packet:
		if value.Min < 0 || value.Max+int64(size) > machine.PacketSafe {
			return deny("R007", "helper argument exceeds the checked packet range")
		}
	case state.Memory:
		if value.Min < 0 || value.Max+int64(size) > int64(value.Size) {
			return deny("R007", "helper argument exceeds the readable buffer bounds")
		}
	default:
		return deny("R007", "helper expects a readable buffer but the argument contains %s", value)
	}
	return nil
}

func gplCompatible(license string) bool {
	switch license {
	case "GPL", "GPL v2", "GPL and additional rights", "Dual BSD/GPL", "Dual MIT/GPL", "Dual MPL/GPL":
		return true
	default:
		return false
	}
}
