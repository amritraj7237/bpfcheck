// Package verifier interprets modeled BPF instructions without loading them.
package verifier

import (
	"encoding/binary"
	"fmt"
	"slices"

	"github.com/amritraj7237/bpfcheck/cfg"
	"github.com/amritraj7237/bpfcheck/progtypes"
	"github.com/amritraj7237/bpfcheck/state"
	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
)

const (
	Accept               = "ACCEPT"
	Reject               = "REJECT"
	Unsupported          = "UNSUPPORTED"
	MaxInstructions      = 1_000_000
	maxStatesPerLocation = 64
)

type Options struct {
	Profile         progtypes.Profile
	Privileged      bool
	Unprivileged    bool
	Trace           bool
	TargetBTF       *btf.Spec
	ObjectBTF       *btf.Spec
	AttachTargetBTF *btf.Spec
}

type Rule struct {
	ID, Name, Kernel string
}

var Rules = []Rule{
	{"R001", "Read of an uninitialized register", "register !read_ok"},
	{"R002", "Write to the read-only frame pointer", "frame pointer is read only"},
	{"R003", "Invalid stack access", "invalid or misaligned access to stack"},
	{"R004", "Read of uninitialized stack bytes", "invalid read from stack"},
	{"R005", "Nullable map pointer dereference", "invalid mem access 'map_value_or_null'"},
	{"R006", "Invalid map value access", "invalid access to map value"},
	{"R007", "Invalid helper arguments", "invalid helper argument type or memory range"},
	{"R008", "Invalid pointer arithmetic", "pointer arithmetic prohibited"},
	{"R009", "Unproven packet bounds", "invalid access to packet"},
	{"R010", "Invalid control flow", "jump out of range or unreachable insn"},
	{"R011", "Invalid exit or unproven termination", "invalid R0 at exit or loop is not bounded"},
	{"R012", "Pointer exposure", "leaks addr into memory"},
	{"R013", "Invalid BPF call depth or combined stack", "call stack too deep or combined stack size too large"},
	{"R014", "Invalid BTF subprogram argument", "subprogram argument type does not match BTF"},
	{"R015", "Unreleased reference", "Unreleased reference id"},
	{"R016", "Invalid program context access", "invalid bpf_context access"},
}

type TraceStep struct {
	PC     int    `json:"instruction"`
	Text   string `json:"text"`
	Effect string `json:"effect,omitempty"`
	File   string `json:"file,omitempty"`
	Line   uint32 `json:"line,omitempty"`
}

type Result struct {
	Program       string      `json:"program"`
	Section       string      `json:"section"`
	Profile       string      `json:"kernel_profile"`
	Verdict       string      `json:"verdict"`
	Rule          string      `json:"rule,omitempty"`
	PC            *int        `json:"instruction,omitempty"`
	Reason        string      `json:"reason"`
	KernelMessage string      `json:"kernel_style_message,omitempty"`
	Path          []int       `json:"path,omitempty"`
	Trace         []TraceStep `json:"trace,omitempty"`
	Processed     int         `json:"processed"`
}

type failure struct {
	rule, reason string
}

func deny(rule, reason string, args ...any) *failure {
	return &failure{rule: rule, reason: fmt.Sprintf(reason, args...)}
}

func unsupported(reason string, args ...any) *failure { return deny("", reason, args...) }

type trace struct {
	index    int
	effect   string
	previous *trace
}

type work struct {
	index    int
	machine  state.Machine
	previous *trace
	backEdge bool
}

type cached struct {
	machine  state.Machine
	previous *trace
}

type checker struct {
	program   *ebpf.ProgramSpec
	maps      map[string]*ebpf.MapSpec
	options   Options
	graph     cfg.Graph
	processed int
	lines     []*btf.Line
	stackUsed []int
	globals   map[int]globalFunction
	kfuncs    map[int]kernelFunction
	attached  map[int64]btf.Type
	lsmReturn bool
}

func Check(name string, program *ebpf.ProgramSpec, maps map[string]*ebpf.MapSpec, options Options) Result {
	if options.Profile.Version == "" {
		options.Profile, _ = progtypes.Kernel("")
	}
	c := checker{program: program, maps: maps, options: options}
	result := Result{Program: name, Section: program.SectionName, Profile: options.Profile.Version}
	if program.ByteOrder != nil && program.ByteOrder != binary.LittleEndian {
		return c.finish(result, unsupported("only little-endian BPF objects are modeled"), nil)
	}
	if !progtypes.Supported(program.Type) {
		if program.Type == ebpf.Extension || program.Type == ebpf.StructOps {
			return c.finish(result, unsupported("%s requires a verified target program or struct_ops registration for %q", program.Type, program.AttachTo), nil)
		}
		return c.finish(result, unsupported("program type %s is outside the modeled contexts", program.Type), nil)
	}
	attached, fault := c.attachContext()
	if fault != nil {
		return c.finish(result, fault, nil)
	}
	c.attached = attached
	if len(program.Instructions) == 0 {
		return c.finish(result, deny("R011", "program has no instructions"), nil)
	}
	if len(program.Instructions) > MaxInstructions {
		return c.finish(result, unsupported("object exceeds the %d-instruction analysis budget", MaxInstructions), nil)
	}
	graph, issue := cfg.Build(program.Instructions)
	c.graph = graph
	if options.Trace {
		c.lines = make([]*btf.Line, len(program.Instructions))
		var previous *btf.Line
		for index, instruction := range program.Instructions {
			if line, ok := instruction.Source().(*btf.Line); ok && line != nil && line.LineNumber() != 0 {
				previous = line
			}
			c.lines[index] = previous
		}
	}
	if issue != nil {
		result.PC, result.Path = &issue.PC, issue.Path
		if options.Trace && len(issue.Path) != 0 {
			byPC := make(map[int]int, len(graph.Nodes))
			for index, node := range graph.Nodes {
				byPC[node.PC] = index
			}
			for _, pc := range issue.Path {
				result.Trace = append(result.Trace, c.traceStep(byPC[pc], ""))
			}
		}
		if issue.Unsupported {
			return c.finish(result, unsupported("%s", issue.Reason), nil)
		}
		return c.finish(result, deny("R010", "%s", issue.Reason), nil)
	}
	c.stackUsed = make([]int, len(graph.Nodes))
	for index, node := range graph.Nodes {
		if !node.Instruction.IsKfuncCall() {
			continue
		}
		function, fault := c.resolveKfunc(node.Instruction)
		if fault != nil {
			return c.finish(result, fault, &trace{index: index})
		}
		if c.kfuncs == nil {
			c.kfuncs = make(map[int]kernelFunction)
		}
		c.kfuncs[node.PC] = function
	}
	if index, fault := c.callLimits(); fault != nil {
		return c.finish(result, fault, &trace{index: index})
	}
	queue := []work{{index: 0, machine: state.Initial()}}
	c.globals = make(map[int]globalFunction)
	for index, node := range graph.Nodes {
		if index == 0 || index != node.Function {
			continue
		}
		definition := btf.FuncMetadata(&node.Instruction)
		if definition == nil || definition.Linkage != btf.GlobalFunc {
			continue
		}
		function, fault := c.globalFunction(definition)
		if fault != nil {
			return c.finish(result, fault, &trace{index: index})
		}
		c.globals[index] = function
		queue = append(queue, work{index: index, machine: state.Subprogram(index, function.args)})
	}
	cache := make(map[int][]cached)
	var last *trace
	for len(queue) > 0 {
		item := queue[len(queue)-1]
		queue = queue[:len(queue)-1]
		node := graph.Nodes[item.index]
		if node.Incoming > 1 || node.LoopHeader || (node.Function == item.index && item.machine.Callback.Helper != 0) {
			entries := cache[item.index]
			skip := false
			for _, entry := range entries {
				if entry.machine.Contains(item.machine) {
					if item.backEdge && isAncestor(entry.previous, item.previous) {
						if item.machine.Contains(entry.machine) {
							return c.finish(result, deny("R011", "the backward edge revisits a covered state without proving termination"), &trace{index: item.index, previous: item.previous})
						}
						continue
					}
					skip = true
					break
				}
			}
			if skip {
				continue
			}
			if len(entries) == maxStatesPerLocation {
				entries = entries[1:]
			}
			cache[item.index] = append(entries, cached{item.machine, item.previous})
		}
		current := &trace{index: item.index, previous: item.previous}
		if c.processed == MaxInstructions {
			return c.finish(result, deny("R011", "analysis reached the %d-instruction budget without proving termination", MaxInstructions), current)
		}
		c.processed++
		next, effect, fault := c.step(node, item.machine)
		current.effect = effect
		if fault != nil {
			return c.finish(result, fault, current)
		}
		if len(next) == 0 {
			last = current
		}
		for _, successor := range next {
			if successor.index < 0 {
				return c.finish(result, deny("R011", "execution reaches the end without an exit instruction"), current)
			}
			successor.previous = current
			// Callback helpers can start another invocation after an exit. That
			// transition is covered by the callback state cache, like a fresh call.
			successor.backEdge = successor.index <= item.index && successor.machine.Frame() == item.machine.Frame() &&
				node.Instruction.OpCode.JumpOp() != asm.Exit
			queue = append(queue, successor)
		}
	}
	if index, fault := c.callLimits(); fault != nil {
		return c.finish(result, fault, &trace{index: index})
	}
	return c.finish(result, nil, last)
}

func isAncestor(ancestor, current *trace) bool {
	for current != nil {
		if current == ancestor {
			return true
		}
		current = current.previous
	}
	return ancestor == nil
}

func (c checker) finish(result Result, fault *failure, last *trace) Result {
	result.Processed = c.processed
	if fault == nil {
		result.Verdict, result.Reason = Accept, "all modeled paths pass the supported checks"
	} else {
		result.Verdict, result.Rule, result.Reason = Reject, fault.rule, fault.reason
		if result.Rule == "" {
			result.Verdict = Unsupported
		} else {
			for _, rule := range Rules {
				if rule.ID == result.Rule {
					result.KernelMessage = rule.Kernel
					break
				}
			}
		}
		if last != nil {
			pc := c.graph.Nodes[last.index].PC
			result.PC = &pc
		}
	}
	if !c.options.Trace && fault == nil {
		return result
	}
	for point := last; point != nil; point = point.previous {
		node := c.graph.Nodes[point.index]
		result.Path = append(result.Path, node.PC)
		if c.options.Trace {
			result.Trace = append(result.Trace, c.traceStep(point.index, point.effect))
		}
	}
	if last != nil {
		slices.Reverse(result.Path)
		slices.Reverse(result.Trace)
	}
	return result
}

func (c checker) traceStep(index int, effect string) TraceStep {
	node := c.graph.Nodes[index]
	step := TraceStep{PC: node.PC, Text: fmt.Sprint(node.Instruction), Effect: effect}
	if line := c.lines[index]; line != nil {
		step.File, step.Line = line.FileName(), line.LineNumber()
	}
	return step
}

func (c checker) step(node cfg.Node, machine state.Machine) ([]work, string, *failure) {
	inst := node.Instruction
	if inst.Dst > asm.R10 || inst.Src > asm.R10 {
		return nil, "", unsupported("instruction names an invalid register")
	}
	if inst.OpCode.Class().IsJump() {
		return c.jump(node, machine)
	}
	var effect string
	var fault *failure
	switch inst.OpCode.Class() {
	case asm.ALUClass, asm.ALU64Class:
		fault = c.alu(inst, &machine)
	case asm.LdClass:
		if node.FunctionAddress >= 0 {
			fault = writable(inst.Dst)
			machine.Registers[inst.Dst] = state.Reg{Kind: state.FunctionPointer, Frame: machine.Frame(), Target: node.FunctionAddress}
		} else {
			fault = c.load(inst, &machine)
		}
	case asm.LdXClass, asm.StXClass, asm.StClass:
		fault = c.memory(inst, &machine)
	default:
		fault = unsupported("opcode %s is outside the modeled instruction set", inst.OpCode)
	}
	if c.options.Trace && fault == nil && inst.OpCode.Class() != asm.StClass && inst.OpCode.Class() != asm.StXClass {
		effect = fmt.Sprintf("R%d = %s", inst.Dst, machine.Registers[inst.Dst])
	}
	return []work{{index: node.Next, machine: machine}}, effect, fault
}

func source(inst asm.Instruction, machine state.Machine) (state.Reg, *failure) {
	if inst.OpCode.Source() != asm.RegSource {
		return state.Constant(uint64(inst.Constant)), nil
	}
	return read(machine, inst.Src)
}

func read(machine state.Machine, reg asm.Register) (state.Reg, *failure) {
	value := machine.Registers[reg]
	if value.Kind == state.NotInit {
		return value, deny("R001", "R%d is read before it is initialized", reg)
	}
	return value, nil
}

func writable(reg asm.Register) *failure {
	if reg == asm.R10 {
		return deny("R002", "R10 is the read-only frame pointer")
	}
	return nil
}
