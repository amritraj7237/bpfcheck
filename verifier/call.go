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
			if fault := helperMap(helper, mapSpec); fault != nil {
				return "", fault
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
		case helpers.Context:
			if arg.Kind != state.Context || arg.Min != 0 || arg.Max != 0 {
				return "", deny("R007", "%s expects the unmodified program context in R%d", helper, reg)
			}
		case helpers.Length:
			if _, fault := bufferLength(helper, arg, reg); fault != nil {
				return "", fault
			}
		case helpers.ReadBuffer, helpers.WriteBuffer, helpers.WriteValue:
			var size bufferSize
			if requirement == helpers.WriteValue {
				size = bufferSize{min: int(mapSpec.ValueSize), max: int(mapSpec.ValueSize)}
			} else {
				size, fault = bufferLength(helper, machine.Registers[reg+1], reg+1)
				if fault != nil {
					return "", fault
				}
			}
			if arg.Kind == state.Packet && !signature.PacketIO {
				return "", deny("R007", "%s does not accept a direct packet buffer", helper)
			}
			if size.max == 0 {
				if fault := c.helperMemory(*machine, arg, 0); fault != nil {
					return "", fault
				}
				continue
			}
			if requirement == helpers.ReadBuffer {
				fault = c.helperMemory(*machine, arg, size.max)
			} else {
				if size.min != size.max {
					// The kernel disables raw output mode for a variable length.
					if fault = c.helperMemory(*machine, arg, size.max); fault != nil {
						return "", fault
					}
				}
				fault = c.helperWrite(machine, arg, size.max)
			}
			if fault != nil {
				return "", fault
			}
		case helpers.Reservation:
			if arg.Kind != state.Memory || arg.Min != 0 || arg.Max != 0 || !machine.HasReference(arg.ID) {
				return "", deny("R007", "%s expects a live, non-NULL ring buffer reservation in R%d", helper, reg)
			}
		case helpers.Format:
			size, fault := bufferLength(helper, machine.Registers[asm.R2], asm.R2)
			if fault != nil {
				return "", fault
			}
			if arg.Kind == state.Packet {
				return "", deny("R007", "%s does not accept a direct packet buffer", helper)
			}
			if fault := c.helperMemory(*machine, arg, size.max); fault != nil {
				return "", fault
			}
		}
	}
	if helper == asm.FnTailCall {
		if machine.InCallback() {
			return "", unsupported("tail calls from callback frames are outside the modeled call graph")
		}
		if reference := machine.FirstReference(); reference != "" {
			return "", deny("R015", "tail call leaves an unreleased %s reference", reference)
		}
	}
	if helper == asm.FnRingbufSubmit || helper == asm.FnRingbufDiscard {
		machine.Release(machine.Registers[asm.R1].ID)
	}
	if signature.MapResult {
		machine.NextPointerID++
		machine.SetReturn(state.Reg{Kind: state.MapValueOrNull, MapName: mapName, ID: machine.NextPointerID})
	} else {
		result := state.Value(domain.Unknown())
		switch signature.Return {
		case helpers.Unsigned32:
			if c.options.Profile.ISA4 {
				result = state.MemoryScalar(4)
			}
		case helpers.RingMemory:
			size, _ := machine.Registers[asm.R2].Number()
			result = state.Reg{Kind: state.MemoryOrNull, ID: machine.AddReference("ring buffer"), Size: int(size.UMax)}
		case helpers.Void:
			result = state.Reg{}
		case helpers.TrustedTask:
			result = state.Reg{Kind: state.KernelObject, BTFName: "task_struct", Trusted: true}
		}
		machine.SetReturn(result)
	}
	if c.options.Trace {
		return fmt.Sprintf("R0 = %s; R1–R5 clobbered", machine.Registers[asm.R0]), nil
	}
	return "", nil
}

func helperMap(helper asm.BuiltinFunc, spec *ebpf.MapSpec) *failure {
	kind := spec.Type
	var allows bool
	switch helper {
	case asm.FnRingbufReserve, asm.FnRingbufOutput:
		allows = kind == ebpf.RingBuf
	case asm.FnPerfEventOutput:
		allows = kind == ebpf.PerfEventArray
	case asm.FnTailCall:
		allows = kind == ebpf.ProgramArray
	case asm.FnMapPushElem, asm.FnMapPopElem, asm.FnMapPeekElem:
		allows = kind == ebpf.Queue || kind == ebpf.Stack
		if (helper == asm.FnMapPushElem || helper == asm.FnMapPopElem) && spec.Flags&mapReadOnlyProgram != 0 {
			return deny("R007", "%s cannot modify a read-only map", helper)
		}
		if (helper == asm.FnMapPopElem || helper == asm.FnMapPeekElem) && spec.Flags&mapWriteOnlyProgram != 0 {
			return deny("R007", "%s cannot read a write-only map", helper)
		}
	case asm.FnRedirectMap:
		allows = kind == ebpf.DevMap || kind == ebpf.DevMapHash || kind == ebpf.CPUMap || kind == ebpf.XSKMap
	default:
		switch kind {
		case ebpf.Hash, ebpf.Array, ebpf.PerCPUHash, ebpf.PerCPUArray, ebpf.LRUHash, ebpf.LRUCPUHash, ebpf.LPMTrie:
			return nil
		default:
			return unsupported("%s is not modeled for map type %s", helper, kind)
		}
	}
	if !allows {
		return deny("R007", "%s cannot use map type %s", helper, kind)
	}
	return nil
}

type bufferSize struct{ min, max int }

func bufferLength(helper asm.BuiltinFunc, length state.Reg, reg asm.Register) (bufferSize, *failure) {
	size, numeric := length.Number()
	if !numeric || size.SMin < 0 || size.UMax >= 1<<29 {
		return bufferSize{}, deny("R007", "%s requires a bounded nonnegative byte count in R%d", helper, reg)
	}
	switch helper {
	case asm.FnRingbufReserve:
		if size.UMin != size.UMax {
			return bufferSize{}, deny("R007", "%s requires a constant allocation size", helper)
		}
	case asm.FnTracePrintk, asm.FnGetCurrentComm, asm.FnGetNsCurrentPidTgid, asm.FnSkbLoadBytes:
		if size.UMin == 0 {
			return bufferSize{}, deny("R007", "%s requires a positive buffer size", helper)
		}
	}
	return bufferSize{min: int(size.UMin), max: int(size.UMax)}, nil
}

func (c checker) helperWrite(machine *state.Machine, value state.Reg, size int) *failure {
	switch value.Kind {
	case state.Stack:
		if value.Min != value.Max || value.Min < -state.StackBytes || value.Max+int64(size) > 0 {
			return deny("R007", "helper destination exceeds the stack bounds")
		}
		c.recordStack(machine, value.Frame, value.Min)
		for offset := int(value.Min); offset < int(value.Min)+size; offset++ {
			if !machine.WriteStackAt(value.Frame, offset, 1, state.MemoryScalar(1)) {
				return deny("R012", "helper destination overlaps a spilled pointer")
			}
		}
	case state.MapValue:
		spec := c.maps[value.MapName]
		if !mapBounds(spec, value.Min, value.Max, size) || spec.Flags&mapReadOnlyProgram != 0 {
			return deny("R007", "helper destination exceeds writable map value bounds")
		}
	case state.Memory:
		if value.ReadOnly || value.Min < 0 || value.Max+int64(size) > int64(value.Size) {
			return deny("R007", "helper destination exceeds writable buffer bounds")
		}
	default:
		return deny("R007", "helper expects a writable buffer but the argument contains %s", value)
	}
	return nil
}

func (c checker) helperMemory(machine state.Machine, value state.Reg, size int) *failure {
	if size < 0 {
		return deny("R007", "helper memory size must be nonnegative")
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
