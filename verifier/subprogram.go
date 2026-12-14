package verifier

import (
	"strings"

	"github.com/amritraj7237/bpfcheck/cfg"
	"github.com/amritraj7237/bpfcheck/domain"
	"github.com/amritraj7237/bpfcheck/state"
	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
)

const maxFrames = 8

type callSummary struct {
	height, stack, beforeTail int
}

func (c checker) callLimits() (int, *failure) {
	calls := make(map[int][]int)
	tail := make(map[int]bool)
	for index, node := range c.graph.Nodes {
		if node.Instruction.IsBuiltinCall() && asm.BuiltinFunc(node.Instruction.Constant) == asm.FnTailCall {
			tail[node.Function] = true
		}
		if node.CallTarget >= 0 || node.FunctionAddress >= 0 {
			if c.options.Unprivileged {
				return index, deny("R013", "BPF subprogram calls require BPF loading privileges")
			}
			calls[node.Function] = append(calls[node.Function], index)
		}
	}
	active := make(map[int]bool)
	summaries := make(map[int]callSummary)
	var visit func(int, int) (callSummary, int, *failure)
	visit = func(entry, depth int) (callSummary, int, *failure) {
		if active[entry] {
			return callSummary{}, entry, deny("R013", "recursive subprogram call")
		}
		if depth > maxFrames {
			return callSummary{}, entry, deny("R013", "BPF calls exceed %d frames", maxFrames)
		}
		if summary, ok := summaries[entry]; ok {
			return summary, entry, nil
		}
		active[entry] = true
		const granularity = 32
		own := (max(c.stackUsed[entry], 1) + granularity - 1) / granularity * granularity
		summary := callSummary{height: 1, stack: own, beforeTail: -1}
		if tail[entry] {
			summary.beforeTail = 0
		}
		for _, index := range calls[entry] {
			node := c.graph.Nodes[index]
			child, at, fault := visit(max(node.CallTarget, node.FunctionAddress), depth+1)
			if fault != nil {
				return callSummary{}, at, fault
			}
			summary.height = max(summary.height, 1+child.height)
			summary.stack = max(summary.stack, own+child.stack)
			if child.beforeTail >= 0 {
				summary.beforeTail = max(summary.beforeTail, own+child.beforeTail)
				if summary.beforeTail >= 256 {
					return callSummary{}, index, deny("R013", "tail call has %d bytes of stack in earlier frames", summary.beforeTail)
				}
			}
			if summary.height > maxFrames {
				return callSummary{}, index, deny("R013", "BPF calls exceed %d frames", maxFrames)
			}
			if summary.stack > state.StackBytes {
				return callSummary{}, index, deny("R013", "combined stack uses %d bytes, exceeding %d", summary.stack, state.StackBytes)
			}
		}
		delete(active, entry)
		summaries[entry] = summary
		return summary, entry, nil
	}
	_, index, fault := visit(0, 1)
	return index, fault
}

func (c checker) recordStack(machine *state.Machine, frame int, minimum int64) {
	entry := machine.FunctionAt(frame)
	c.stackUsed[entry] = max(c.stackUsed[entry], -int(minimum))
}

type globalFunction struct {
	name string
	args [5]state.Reg
}

func btfScalar(typ btf.Type) bool {
	switch btf.UnderlyingType(typ).(type) {
	case *btf.Int, *btf.Enum:
		return true
	default:
		return false
	}
}

func (c checker) globalFunction(definition *btf.Func) (globalFunction, *failure) {
	function := globalFunction{name: definition.Name}
	prototype, ok := btf.UnderlyingType(definition.Type).(*btf.FuncProto)
	if !ok || len(prototype.Params) > len(function.args) || !btfScalar(prototype.Return) {
		return function, unsupported("global function %s has an unmodeled BTF prototype", definition.Name)
	}
	for index, param := range prototype.Params {
		var tag string
		if index < len(definition.ParamTags) {
			for _, candidate := range definition.ParamTags[index] {
				if !strings.HasPrefix(candidate, "arg:") {
					continue
				}
				if tag != "" || (candidate != "arg:ctx" && candidate != "arg:nonnull") || !c.options.Profile.ISA4 {
					return function, unsupported("global function %s has an unmodeled BTF tag %q", definition.Name, candidate)
				}
				tag = candidate
			}
		}
		if tag == "" && btfScalar(param.Type) {
			function.args[index] = state.Value(domain.Unknown())
			continue
		}
		if pointer, ok := btf.UnderlyingType(param.Type).(*btf.Pointer); ok {
			pointed := btf.UnderlyingType(pointer.Target)
			if name := pointed.TypeName(); c.contextType(name) {
				function.args[index] = state.Reg{Kind: state.Context}
				continue
			}
			if c.options.Profile.ISA4 && nameOfMemoryType(pointed) && tag != "arg:ctx" {
				if size, err := btf.Sizeof(pointed); err == nil && size > 0 {
					arg := state.Reg{Kind: state.MemoryOrNull, Size: size, ID: uint64(index + 1)}
					if tag == "arg:nonnull" {
						arg.Kind = state.Memory
					}
					function.args[index] = arg
					continue
				}
			}
		}
		return function, unsupported("global function %s has an unmodeled BTF type for R%d", definition.Name, index+1)
	}
	return function, nil
}

func nameOfMemoryType(typ btf.Type) bool {
	if typ.TypeName() == "bpf_dynptr" {
		return false
	}
	switch typ.(type) {
	case *btf.Int, *btf.Enum, *btf.Struct, *btf.Array:
		return true
	default:
		return false
	}
}

func (c checker) contextType(name string) bool {
	switch c.program.Type {
	case ebpf.SocketFilter, ebpf.SchedCLS, ebpf.CGroupSKB:
		return name == "__sk_buff"
	case ebpf.XDP:
		return name == "xdp_md" || name == "xdp_buff"
	case ebpf.Kprobe:
		return name == "pt_regs"
	case ebpf.RawTracepoint:
		return name == "bpf_raw_tracepoint_args"
	default:
		return false
	}
}

func (c checker) subprogram(node cfg.Node, machine state.Machine) ([]work, string, *failure) {
	if node.Instruction.Dst != 0 || node.Instruction.Offset != 0 || node.Instruction.OpCode.Class() != asm.JumpClass {
		return nil, "", deny("R010", "subprogram call uses reserved instruction fields")
	}
	if function, ok := c.globals[node.CallTarget]; ok {
		for index, expected := range function.args {
			reg := asm.Register(index + 1)
			if fault := c.globalArgument(&machine, function.name, reg, expected); fault != nil {
				return nil, "", fault
			}
		}
		machine.SetReturn(state.Value(domain.Unknown()))
		return []work{{index: node.Next, machine: machine}}, "call " + function.name, nil
	}
	return []work{{index: node.CallTarget, machine: machine.Enter(node.CallTarget, node.Next)}}, "enter subprogram", nil
}

func (c checker) globalArgument(machine *state.Machine, name string, reg asm.Register, expected state.Reg) *failure {
	arg := machine.Registers[reg]
	switch expected.Kind {
	case state.NotInit:
		return nil
	case state.Scalar:
		if _, ok := arg.Number(); ok {
			return nil
		}
	case state.Context:
		if arg.Kind == state.Context && arg.Min == 0 && arg.Max == 0 {
			return nil
		}
	case state.Memory, state.MemoryOrNull:
		if value, ok := arg.Number(); expected.Kind == state.MemoryOrNull && ok && value.UMax == 0 {
			return nil
		}
		if expected.Kind == state.MemoryOrNull && (arg.Kind == state.MapValueOrNull || arg.Kind == state.MemoryOrNull) {
			if arg.Kind == state.MapValueOrNull {
				arg.Kind = state.MapValue
			} else {
				arg.Kind = state.Memory
			}
		}
		if c.globalMemory(machine, arg, expected.Size) {
			return nil
		}
	}
	return deny("R014", "global function %s expects %s in R%d, got %s", name, expected, reg, arg)
}

func (c checker) globalMemory(machine *state.Machine, arg state.Reg, size int) bool {
	// The independently checked body may write anywhere in this buffer.
	// Forget stack values while preserving initialization and pointer-spill checks.
	switch arg.Kind {
	case state.MapValue:
		spec := c.maps[arg.MapName]
		return mapBounds(spec, arg.Min, arg.Max, size) && spec.Flags&(mapReadOnlyProgram|mapWriteOnlyProgram) == 0
	case state.Memory:
		return !arg.ReadOnly && arg.Min >= 0 && arg.Max+int64(size) <= int64(arg.Size)
	case state.Stack:
		strict := c
		strict.options.Unprivileged = true
		if strict.helperMemory(*machine, arg, size) != nil {
			return false
		}
		for offset := int(arg.Min); offset < int(arg.Min)+size; offset++ {
			machine.WriteStackAt(arg.Frame, offset, 1, state.MemoryScalar(1))
		}
		return true
	default:
		return false
	}
}
