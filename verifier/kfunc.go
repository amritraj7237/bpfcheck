package verifier

import (
	"fmt"
	"math"
	"strings"

	"github.com/amritraj7237/bpfcheck/state"
	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
)

type kfuncEffect uint8

const (
	acquireByID kfuncEffect = iota
	acquireFromReference
	releaseReference
)

type kernelFunction struct {
	name     string
	typeName string
	effect   kfuncEffect
}

func (c checker) resolveKfunc(ins asm.Instruction) (kernelFunction, *failure) {
	name := ins.Reference()
	target := c.options.TargetBTF
	var definition *btf.Func
	if target != nil && ins.Offset == 0 {
		if name != "" {
			_ = target.TypeByName(name, &definition)
		} else if ins.Constant > 0 && ins.Constant <= math.MaxUint32 {
			if typ, err := target.TypeByID(btf.TypeID(ins.Constant)); err == nil {
				definition, _ = typ.(*btf.Func)
			}
		}
	}
	if definition == nil {
		if name == "" {
			name = fmt.Sprintf("BTF ID %d", ins.Constant)
		}
		return kernelFunction{}, unsupported("kfunc %s cannot be resolved from target BTF", name)
	}
	name = definition.Name
	if !c.options.Profile.ISA4 || c.options.Unprivileged ||
		(c.program.Type != ebpf.XDP && c.program.Type != ebpf.SchedCLS && c.program.Type != ebpf.Tracing) || !gplCompatible(c.program.License) {
		return kernelFunction{}, unsupported("kfunc %s is outside the modeled program types, privileges or kernel profile", name)
	}
	if ins.Dst != 0 || ins.OpCode.Class() != asm.JumpClass {
		return kernelFunction{}, deny("R010", "kfunc %s call uses reserved instruction fields", name)
	}
	// These flags come from the Linux 6.8 kfunc registration. A vmlinux BTF
	// type supplies the prototype but does not carry that registration table.
	function := kernelFunction{name: name, typeName: "task_struct"}
	switch name {
	case "bpf_task_from_pid":
		function.effect = acquireByID
	case "bpf_task_acquire":
		function.effect = acquireFromReference
	case "bpf_task_release":
		function.effect = releaseReference
	default:
		return kernelFunction{}, unsupported("kfunc %s has no verified flag and argument model", name)
	}
	if !function.matches(definition) {
		return kernelFunction{}, unsupported("kfunc %s has an unmodeled BTF prototype or annotation (%+v; tags %q; parameter tags %q)",
			name, definition.Type, definition.Tags, definition.ParamTags)
	}
	if source := c.options.ObjectBTF; source != nil && ins.Reference() != "" {
		var local *btf.Func
		if err := source.TypeByName(name, &local); err != nil || btf.CheckTypeCompatibility(local.Type, definition.Type) != nil {
			return kernelFunction{}, unsupported("kfunc %s has an incompatible object BTF declaration", name)
		}
	}
	return function, nil
}

func (f kernelFunction) matches(definition *btf.Func) bool {
	prototype, ok := btf.UnderlyingType(definition.Type).(*btf.FuncProto)
	if !ok || len(prototype.Params) != 1 {
		return false
	}
	for _, tag := range definition.Tags {
		if strings.HasPrefix(tag, "arg:") || (strings.HasPrefix(tag, "KF_") && !f.acceptsFlag(tag)) {
			return false
		}
	}
	for _, tags := range definition.ParamTags {
		if len(tags) != 0 {
			return false
		}
	}
	if strings.Contains(prototype.Params[0].Name, "__") {
		return false
	}
	input := btf.UnderlyingType(prototype.Params[0].Type)
	if f.effect == acquireByID {
		number, ok := input.(*btf.Int)
		return ok && number.Size == 4 && pointerToStruct(prototype.Return) == f.typeName
	}
	if pointerToStruct(input) != f.typeName {
		return false
	}
	if f.effect == releaseReference {
		_, void := btf.UnderlyingType(prototype.Return).(*btf.Void)
		return void
	}
	return pointerToStruct(prototype.Return) == f.typeName
}

func (f kernelFunction) acceptsFlag(tag string) bool {
	switch tag {
	case "KF_ACQUIRE", "KF_RET_NULL":
		return f.effect != releaseReference
	case "KF_RELEASE":
		return f.effect == releaseReference
	case "KF_RCU", "KF_TRUSTED_ARGS":
		return f.effect == acquireFromReference
	default:
		return false
	}
}

func pointerToStruct(typ btf.Type) string {
	if pointer, ok := btf.UnderlyingType(typ).(*btf.Pointer); ok {
		if value, ok := btf.UnderlyingType(pointer.Target).(*btf.Struct); ok {
			return value.Name
		}
	}
	return ""
}

func callKfunc(function kernelFunction, machine *state.Machine) *failure {
	arg := machine.Registers[asm.R1]
	usableReference := machine.HasReference(arg.ID) || (function.effect == acquireFromReference && arg.Trusted)
	if function.effect == acquireByID {
		if _, numeric := arg.Number(); !numeric {
			return deny("R014", "kfunc %s expects a scalar in R1", function.name)
		}
	} else if arg.Kind != state.KernelObject || arg.BTFName != function.typeName || !usableReference {
		return deny("R014", "kfunc %s expects a live %s reference in R1", function.name, function.typeName)
	}
	if function.effect == releaseReference {
		machine.Release(arg.ID)
		machine.SetReturn(state.Reg{})
	} else {
		id := machine.AddReference(function.typeName)
		machine.SetReturn(state.Reg{Kind: state.KernelObjectOrNull, ID: id, BTFName: function.typeName})
	}
	return nil
}
