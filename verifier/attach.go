package verifier

import (
	"github.com/amritraj7237/bpfcheck/state"
	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
)

func (c *checker) attachContext() (map[int64]btf.Type, *failure) {
	program := c.program
	if program.Type != ebpf.Tracing && program.Type != ebpf.LSM {
		return nil, nil
	}
	target := c.options.TargetBTF
	if c.options.AttachTargetBTF != nil &&
		(program.AttachType == ebpf.AttachTraceFEntry || program.AttachType == ebpf.AttachTraceFExit) {
		target = c.options.AttachTargetBTF
	}
	if target == nil || program.AttachTo == "" {
		return nil, unsupported("%s attach target %q needs target BTF", program.Type, program.AttachTo)
	}
	var params []btf.FuncParam
	var result btf.Type
	name := program.AttachTo
	switch program.AttachType {
	case ebpf.AttachTraceIter:
		switch name {
		case "task", "task_file", "task_vma":
		default:
			return nil, unsupported("iterator target %q has no modeled BTF layout", name)
		}
		var layout *btf.Struct
		if target.TypeByName("bpf_iter__"+name, &layout) != nil {
			return nil, unsupported("iterator target %q has no context in target BTF", name)
		}
		fields := make(map[int64]btf.Type, len(layout.Members))
		for _, member := range layout.Members {
			if member.Offset%64 != 0 || member.BitfieldSize != 0 {
				return nil, unsupported("iterator target %q has an unmodeled context layout", name)
			}
			fields[int64(member.Offset)/8] = member.Type
		}
		return fields, nil
	case ebpf.AttachTraceRawTp:
		var hook *btf.Typedef
		if target.TypeByName("btf_trace_"+name, &hook) != nil {
			return nil, unsupported("raw tracepoint %q is absent from target BTF", name)
		}
		pointer, ok := btf.UnderlyingType(hook.Type).(*btf.Pointer)
		if !ok {
			return nil, unsupported("raw tracepoint %q has an unmodeled BTF prototype", name)
		}
		prototype, ok := btf.UnderlyingType(pointer.Target).(*btf.FuncProto)
		if !ok || len(prototype.Params) == 0 {
			return nil, unsupported("raw tracepoint %q has an unmodeled BTF prototype", name)
		}
		params = prototype.Params[1:]
	case ebpf.AttachTraceFEntry, ebpf.AttachTraceFExit, ebpf.AttachLSMMac:
		if program.AttachType == ebpf.AttachLSMMac {
			if !gplCompatible(program.License) {
				return nil, deny("R014", "LSM programs require a GPL-compatible license")
			}
			name = "bpf_lsm_" + name
		}
		var hook *btf.Func
		if target.TypeByName(name, &hook) != nil {
			return nil, unsupported("attach target %q is absent or ambiguous in target BTF", name)
		}
		prototype, ok := btf.UnderlyingType(hook.Type).(*btf.FuncProto)
		if !ok {
			return nil, unsupported("attach target %q has an unmodeled BTF prototype", name)
		}
		params, result = prototype.Params, prototype.Return
	default:
		return nil, unsupported("attach target %q has an unmodeled %s attachment contract", name, program.AttachType)
	}
	fields := make(map[int64]btf.Type, len(params)+1)
	for index, param := range params {
		if !btfScalar(param.Type) && pointerToStruct(param.Type) == "" {
			// Unknown slots are validated only when the instruction reads them.
			fields[int64(index)*8] = nil
		} else {
			fields[int64(index)*8] = param.Type
		}
	}
	if (program.AttachType == ebpf.AttachTraceFExit || program.AttachType == ebpf.AttachLSMMac) && result != nil {
		if _, void := btf.UnderlyingType(result).(*btf.Void); !void {
			fields[int64(len(params))*8] = result
			// Newer targets enforce a hook-specific return range. The BTF
			// symbol identifies that verifier feature even on a reused profile.
			var rangeCheck *btf.Func
			c.lsmReturn = program.AttachType == ebpf.AttachLSMMac &&
				target.TypeByName("bpf_lsm_get_retval_range", &rangeCheck) == nil
		}
	}
	return fields, nil
}

func (c checker) attachedRead(offset int64, size int, write bool) (state.Reg, *failure) {
	typ, present := c.attached[offset]
	if !present || write || size != 8 {
		return state.Reg{}, deny("R016", "%s context does not allow a %d-byte access at offset %d", c.program.Type, size, offset)
	}
	if typ == nil {
		return state.Reg{}, unsupported("BTF context slot at offset %d has an unmodeled type", offset)
	}
	if btfScalar(typ) {
		return state.MemoryScalar(size), nil
	}
	if name := pointerToStruct(typ); name != "" {
		return state.Reg{Kind: state.KernelObjectOrNull, BTFName: name}, nil
	}
	return state.Reg{}, unsupported("BTF context slot at offset %d is outside the modeled register types", offset)
}
