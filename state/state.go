// Package state represents the registers and byte-level stack of a BPF path.
package state

import (
	"fmt"
	"maps"
	"math"

	"github.com/amritraj7237/bpfcheck/domain"
	"github.com/cilium/ebpf/asm"
)

const StackBytes = 512

type Kind uint8

const (
	NotInit Kind = iota
	Scalar
	Null
	Context
	Stack
	Map
	MapValue
	MapValueOrNull
	Packet
	PacketEnd
	Memory
	MemoryOrNull
	KernelObject
	KernelObjectOrNull
	FunctionPointer
)

var kindNames = [...]string{"not_init", "scalar", "null", "ctx", "stack", "map", "map_value", "map_value_or_null", "packet", "packet_end", "mem", "mem_or_null", "kernel_object", "kernel_object_or_null", "function"}

type Reg struct {
	Kind     Kind
	Scalar   domain.Scalar
	Min, Max int64
	MapName  string
	ID       uint64
	Frame    int
	Size     int
	ReadOnly bool
	BTFName  string
	Target   int
	Trusted  bool
}

func Value(s domain.Scalar) Reg { return Reg{Kind: Scalar, Scalar: s} }
func Constant(v uint64) Reg     { return Value(domain.Constant(v)) }

func (reg Reg) Number() (domain.Scalar, bool) {
	if reg.Kind == Null {
		return domain.Constant(0), true
	}
	return reg.Scalar, reg.Kind == Scalar
}

func (reg Reg) String() string {
	if reg.Kind == Scalar {
		return fmt.Sprintf("scalar [%d,%d]", reg.Scalar.UMin, reg.Scalar.UMax)
	}
	if reg.MapName != "" {
		return fmt.Sprintf("%s(%s)+[%d,%d]", kindNames[reg.Kind], reg.MapName, reg.Min, reg.Max)
	}
	if reg.BTFName != "" {
		return fmt.Sprintf("%s(%s)", kindNames[reg.Kind], reg.BTFName)
	}
	return kindNames[reg.Kind]
}

func (reg Reg) Contains(other Reg) bool {
	if reg.Kind != other.Kind || reg.ID != other.ID || reg.MapName != other.MapName ||
		reg.Frame != other.Frame || reg.Size != other.Size || reg.ReadOnly != other.ReadOnly || reg.BTFName != other.BTFName ||
		reg.Target != other.Target || reg.Trusted != other.Trusted {
		return false
	}
	if reg.Kind == Scalar {
		return reg.Scalar.Contains(other.Scalar)
	}
	return reg.Min <= other.Min && reg.Max >= other.Max
}

type slot struct {
	initialized uint8
	zero        uint8
	spilled     bool
	reg         Reg
}

type Machine struct {
	Registers     [11]Reg
	PacketSafe    int64
	NextPointerID uint64
	stack         *[StackBytes / 8]slot
	live          map[uint64]string
	caller        *Machine
	frame         int
	function      int
	resume        int
	Callback      Callback
}

type Callback struct {
	Helper    asm.BuiltinFunc
	Arguments [5]Reg
	Remaining int
	MaxReturn uint64
}

func Initial() Machine {
	var m Machine
	m.Registers[asm.R1] = Reg{Kind: Context}
	m.Registers[asm.R10] = Reg{Kind: Stack}
	return m
}

func Subprogram(function int, arguments [5]Reg) Machine {
	m := Initial()
	m.function = function
	copy(m.Registers[asm.R1:asm.R6], arguments[:])
	for _, arg := range arguments {
		m.NextPointerID = max(m.NextPointerID, arg.ID)
	}
	return m
}

func (m Machine) Frame() int { return m.frame }

func (m Machine) CallbackKeepsReferences() bool {
	return m.caller != nil && maps.Equal(m.live, m.caller.live)
}

func (m Machine) InCallback() bool {
	for frame := &m; frame != nil; frame = frame.caller {
		if frame.Callback.Helper != 0 {
			return true
		}
	}
	return false
}

func (m Machine) FunctionAt(frame int) int {
	for m.frame > frame {
		m = *m.caller
	}
	return m.function
}

func (m Machine) Enter(function, resume int) Machine {
	callee := Machine{caller: &m, frame: m.frame + 1, function: function, resume: resume,
		PacketSafe: m.PacketSafe, NextPointerID: m.NextPointerID, live: m.live}
	copy(callee.Registers[asm.R1:asm.R6], m.Registers[asm.R1:asm.R6])
	callee.Registers[asm.R10] = Reg{Kind: Stack, Frame: callee.frame}
	return callee
}

func (m *Machine) SetReturn(value Reg) {
	clear(m.Registers[asm.R1:asm.R6])
	m.Registers[asm.R0] = value
}

func (m Machine) Return(value Reg) (Machine, int) {
	caller := *m.caller
	caller.PacketSafe, caller.NextPointerID = m.PacketSafe, m.NextPointerID
	caller.live = m.live
	caller.SetReturn(value)
	return caller, m.resume
}

func (m Machine) Contains(other Machine) bool {
	if m.PacketSafe > other.PacketSafe || m.frame != other.frame || m.function != other.function || m.resume != other.resume || m.Callback != other.Callback {
		return false
	}
	for index, reg := range m.Registers {
		if !reg.Contains(other.Registers[index]) {
			return false
		}
	}
	if !maps.Equal(m.live, other.live) {
		return false
	}
	if m.caller != other.caller && !m.caller.Contains(*other.caller) {
		return false
	}
	if m.stack == other.stack {
		return true
	}
	for index := 0; index < StackBytes/8; index++ {
		s, t := m.getSlot(index), other.getSlot(index)
		if s.initialized != t.initialized || s.zero != t.zero || s.spilled != t.spilled ||
			(s.spilled && !s.reg.Contains(t.reg)) {
			return false
		}
	}
	return true
}

func (m Machine) getSlot(index int) slot {
	if m.stack == nil {
		return slot{}
	}
	return m.stack[index]
}

func (m *Machine) cloneStack() {
	newStack := new([StackBytes / 8]slot)
	if m.stack != nil {
		*newStack = *m.stack
	}
	m.stack = newStack
}

// ReadStack reports initialization and whether a partial read exposes pointer bytes.
// The caller validates bounds and alignment.
func (m Machine) ReadStack(offset, size int) (Reg, bool, bool) {
	start := StackBytes + offset
	if size == 8 && start%8 == 0 {
		s := m.getSlot(start / 8)
		if s.spilled {
			return s.reg, s.reg.Kind != NotInit, s.reg.Kind == NotInit
		}
	}
	zero, initialized, pointerBytes := true, true, false
	for index := start; index < start+size; index++ {
		s := m.getSlot(index / 8)
		bit := uint8(1 << (index % 8))
		initialized = initialized && s.initialized&bit != 0
		zero = zero && s.zero&bit != 0
		if s.spilled {
			_, number := s.reg.Number()
			pointerBytes = pointerBytes || !number
		}
	}
	if !initialized {
		return MemoryScalar(size), false, pointerBytes
	}
	if zero {
		return Constant(0), true, pointerBytes
	}
	return MemoryScalar(size), true, pointerBytes
}

func (m Machine) ReadStackAt(frame, offset, size int) (Reg, bool, bool) {
	for m.frame > frame {
		m = *m.caller
	}
	return m.ReadStack(offset, size)
}

func (m *Machine) WriteStackAt(frame, offset, size int, reg Reg) bool {
	if m.frame == frame {
		return m.WriteStack(offset, size, reg)
	}
	caller := *m.caller
	if !caller.WriteStackAt(frame, offset, size, reg) {
		return false
	}
	m.caller = &caller
	return true
}

// WriteStack returns false when a write would partially overwrite a pointer spill.
func (m *Machine) WriteStack(offset, size int, reg Reg) bool {
	start := StackBytes + offset
	if size == 8 && start%8 == 0 {
		m.cloneStack()
		s := slot{initialized: math.MaxUint8, spilled: true, reg: reg}
		if number, ok := reg.Number(); ok && number.UMax == 0 {
			s.zero = math.MaxUint8
		}
		m.stack[start/8] = s
		return true
	}
	for index := start; index < start+size; index++ {
		s := m.getSlot(index / 8)
		if s.spilled {
			if _, number := s.reg.Number(); !number {
				return false
			}
		}
	}
	m.cloneStack()
	number, numeric := reg.Number()
	for index := start; index < start+size; index++ {
		s := &m.stack[index/8]
		bit := uint8(1 << (index % 8))
		s.initialized |= bit
		s.spilled = false
		s.reg = Reg{}
		if numeric && number.UMax == 0 {
			s.zero |= bit
		} else {
			s.zero &^= bit
		}
	}
	return true
}

func (m *Machine) RefineNull(id uint64, isNull bool) {
	if isNull && m.HasReference(id) {
		m.live = maps.Clone(m.live)
		delete(m.live, id)
	}
	m.changeAliases(func(reg Reg) bool { return nullable(reg, id) }, func(reg *Reg) {
		if isNull {
			*reg = Reg{Kind: Null}
		} else {
			switch reg.Kind {
			case MemoryOrNull:
				reg.Kind = Memory
			case KernelObjectOrNull:
				reg.Kind = KernelObject
			case MapValueOrNull:
				reg.Kind = MapValue
			}
		}
	})
}

func (m *Machine) AddReference(name string) uint64 {
	m.NextPointerID++
	if m.live == nil {
		m.live = make(map[uint64]string)
	} else {
		m.live = maps.Clone(m.live)
	}
	m.live[m.NextPointerID] = name
	return m.NextPointerID
}

func (m Machine) HasReference(id uint64) bool { return m.live[id] != "" }

func (m Machine) FirstReference() string {
	var first uint64
	for id := range m.live {
		if first == 0 || id < first {
			first = id
		}
	}
	return m.live[first]
}

func (m *Machine) Release(id uint64) {
	m.live = maps.Clone(m.live)
	delete(m.live, id)
	m.changeAliases(func(reg Reg) bool { return reg.ID == id }, func(reg *Reg) { *reg = Reg{} })
}

func (m *Machine) changeAliases(match func(Reg) bool, change func(*Reg)) {
	for index := range m.Registers {
		if match(m.Registers[index]) {
			change(&m.Registers[index])
		}
	}
	if m.stack != nil {
		for _, entry := range m.stack {
			if entry.spilled && match(entry.reg) {
				m.cloneStack()
				for index := range m.stack {
					if m.stack[index].spilled && match(m.stack[index].reg) {
						change(&m.stack[index].reg)
					}
				}
				break
			}
		}
	}
	if m.caller != nil {
		caller := *m.caller
		caller.changeAliases(match, change)
		m.caller = &caller
	}
}

func nullable(reg Reg, id uint64) bool {
	return reg.ID == id && (reg.Kind == MapValueOrNull || reg.Kind == MemoryOrNull || reg.Kind == KernelObjectOrNull)
}

func MemoryScalar(size int) Reg {
	return Value(domain.FromBits(domain.Tnum{Mask: uint64(1)<<(8*size) - 1}))
}
