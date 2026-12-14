package verifier

import (
	"github.com/amritraj7237/bpfcheck/cfg"
	"github.com/amritraj7237/bpfcheck/domain"
	"github.com/amritraj7237/bpfcheck/state"
	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
)

func (c checker) callback(node cfg.Node, machine state.Machine, helper asm.BuiltinFunc) ([]work, string, *failure) {
	if c.options.Profile.Version == "5.15" && (helper == asm.FnLoop || helper == asm.FnFindVma || helper == asm.FnUserRingbufDrain) {
		return nil, "", unsupported("callback helper %s is outside the %s kernel profile", helper, c.options.Profile.Version)
	}
	if c.options.Unprivileged || machine.Frame()+1 >= maxFrames {
		return nil, "", deny("R013", "callback requires BPF loading privileges and an available call frame")
	}
	if node.Instruction.Offset != 0 || node.Instruction.OpCode.Class() != asm.JumpClass {
		return nil, "", deny("R010", "callback helper call uses reserved instruction fields")
	}
	regs := machine.Registers
	address := regs[asm.R2]
	if helper == asm.FnFindVma {
		address = regs[asm.R3]
	}
	if address.Kind != state.FunctionPointer || address.Frame != machine.Frame() {
		return nil, "", unsupported("%s needs a statically resolved callback from the calling frame", helper)
	}
	callback := state.Callback{Helper: helper, Remaining: 1, MaxReturn: 1}
	switch helper {
	case asm.FnLoop:
		count, ok := regs[asm.R1].Number()
		if !ok || !scalarRegister(regs[asm.R4]) || !callbackContext(regs[asm.R3]) {
			return nil, "", deny("R007", "%s expects a scalar count, stack-or-NULL context and scalar flags", helper)
		}
		callback.Arguments[0] = state.Value(domain.Unknown())
		callback.Arguments[1] = regs[asm.R3]
		callback.Remaining = -1
		if count.UMax <= 64 {
			callback.Remaining = max(1, int(count.UMax))
		}
	case asm.FnForEachMapElem, asm.FnUserRingbufDrain:
		arg := regs[asm.R1]
		spec := c.maps[arg.MapName]
		if spec == nil || arg.Kind != state.Map || !callbackContext(regs[asm.R3]) || !scalarRegister(regs[asm.R4]) {
			return nil, "", deny("R007", "%s expects a map, stack-or-NULL context and scalar flags", helper)
		}
		callback.Remaining = -1
		if helper == asm.FnUserRingbufDrain {
			if spec.Type != ebpf.UserRingbuf {
				return nil, "", deny("R007", "%s expects a user ring buffer map", helper)
			}
			callback.Arguments[0] = state.Reg{Kind: state.KernelObject, BTFName: "bpf_dynptr"}
			callback.Arguments[1] = regs[asm.R3]
		} else {
			switch spec.Type {
			case ebpf.Array, ebpf.PerCPUArray, ebpf.Hash, ebpf.PerCPUHash, ebpf.LRUHash, ebpf.LRUCPUHash:
			default:
				return nil, "", unsupported("%s has no modeled iterator for map type %s", helper, spec.Type)
			}
			callback.Arguments = mapCallbackArgs(arg.MapName, spec)
			callback.Arguments[3] = regs[asm.R3]
		}
	case asm.FnFindVma:
		arg := regs[asm.R1]
		if c.program.Type != ebpf.Kprobe && c.program.Type != ebpf.TracePoint && c.program.Type != ebpf.RawTracepoint &&
			c.program.Type != ebpf.Tracing && c.program.Type != ebpf.PerfEvent {
			return nil, "", deny("R007", "%s is unavailable for %s", helper, c.program.Type)
		}
		if arg.Kind != state.KernelObject || arg.BTFName != "task_struct" || (!arg.Trusted && !machine.HasReference(arg.ID)) ||
			!scalarRegister(regs[asm.R2]) || !callbackContext(regs[asm.R4]) || !scalarRegister(regs[asm.R5]) {
			return nil, "", unsupported("%s needs a live task reference, a scalar address, stack-or-NULL context and scalar flags", helper)
		}
		callback.Arguments[0] = arg
		callback.Arguments[1] = state.Reg{Kind: state.KernelObject, BTFName: "vm_area_struct"}
		callback.Arguments[2] = regs[asm.R4]
	case asm.FnTimerSetCallback:
		arg := regs[asm.R1]
		spec := c.maps[arg.MapName]
		if !gplCompatible(c.program.License) {
			return nil, "", deny("R007", "%s requires a GPL-compatible BPF program license", helper)
		}
		if arg.Kind != state.MapValue || !timerField(spec, arg) || machine.FirstReference() != "" {
			return nil, "", unsupported("%s needs a BTF timer field and an asynchronous callback without inherited references", helper)
		}
		callback.Arguments = mapCallbackArgs(arg.MapName, spec)
		callback.MaxReturn = 0
	}
	callee := enterCallback(machine, address.Target, node.Next, callback)
	machine.SetReturn(state.Value(domain.Unknown()))
	return []work{{index: node.Next, machine: machine}, {index: address.Target, machine: callee}}, "verify callback for " + helper.String(), nil
}

func enterCallback(machine state.Machine, target, resume int, callback state.Callback) state.Machine {
	callee := machine.Enter(target, resume)
	callee.Callback = callback
	copy(callee.Registers[asm.R1:asm.R6], callback.Arguments[:])
	return callee
}

func (c checker) callbackReturn(function int, machine state.Machine, value state.Reg) ([]work, string, *failure) {
	callback := machine.Callback
	returned, numeric := value.Number()
	if !numeric || returned.UMax > callback.MaxReturn {
		return nil, "", deny("R011", "%s callback requires R0 in [0,%d]", callback.Helper, callback.MaxReturn)
	}
	if !machine.CallbackKeepsReferences() {
		return nil, "", deny("R015", "%s callback must preserve the caller's reference set", callback.Helper)
	}
	caller, resume := machine.Return(state.Value(domain.Unknown()))
	next := []work{{index: resume, machine: caller}}
	if returned.UMin == 0 && callback.Remaining != 1 {
		if callback.Remaining > 1 {
			callback.Remaining--
		}
		// Repeated callbacks use the normal state cache. An unchanged abstract
		// state closes the proof for any additional kernel invocations.
		next = append(next, work{index: function, machine: enterCallback(caller, function, resume, callback)})
	}
	return next, "return from callback", nil
}

func mapCallbackArgs(name string, spec *ebpf.MapSpec) [5]state.Reg {
	return [5]state.Reg{
		{Kind: state.Map, MapName: name},
		{Kind: state.Memory, Size: int(spec.KeySize), ReadOnly: true},
		{Kind: state.MapValue, MapName: name},
	}
}

func timerField(spec *ebpf.MapSpec, arg state.Reg) bool {
	if spec == nil || spec.Value == nil || arg.Min != arg.Max {
		return false
	}
	switch spec.Type {
	case ebpf.Array, ebpf.Hash, ebpf.LRUHash:
	default:
		return false
	}
	value, ok := btf.UnderlyingType(spec.Value).(*btf.Struct)
	if !ok {
		return false
	}
	for _, member := range value.Members {
		if int64(member.Offset) == arg.Min*8 && btf.UnderlyingType(member.Type).TypeName() == "bpf_timer" {
			return true
		}
	}
	return false
}

func scalarRegister(reg state.Reg) bool {
	_, ok := reg.Number()
	return ok
}

func callbackContext(reg state.Reg) bool {
	if reg.Kind == state.Stack {
		return reg.Min == reg.Max && reg.Min >= -state.StackBytes && reg.Max <= 0
	}
	value, ok := reg.Number()
	return ok && value.UMax == 0
}
