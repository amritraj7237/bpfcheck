// Package state represents the registers and byte-level stack of a BPF path.
package state

import (
	"fmt"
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
)

var kindNames = [...]string{"not_init", "scalar", "null", "ctx", "stack", "map", "map_value", "map_value_or_null", "packet", "packet_end"}

type Reg struct {
	Kind     Kind
	Scalar   domain.Scalar
	Min, Max int64
	MapName  string
	ID       uint64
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
	return kindNames[reg.Kind]
}

func (reg Reg) Contains(other Reg) bool {
	if reg.Kind != other.Kind || reg.ID != other.ID || reg.MapName != other.MapName {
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
}

func Initial() Machine {
	var m Machine
	m.Registers[asm.R1] = Reg{Kind: Context}
	m.Registers[asm.R10] = Reg{Kind: Stack}
	return m
}

func (m Machine) Contains(other Machine) bool {
	if m.PacketSafe > other.PacketSafe {
		return false
	}
	for index, reg := range m.Registers {
		if !reg.Contains(other.Registers[index]) {
			return false
		}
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
			return s.reg, true, false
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
	refine := func(reg *Reg) {
		if reg.Kind == MapValueOrNull && reg.ID == id {
			if isNull {
				*reg = Reg{Kind: Null}
			} else {
				reg.Kind = MapValue
			}
		}
	}
	for index := range m.Registers {
		refine(&m.Registers[index])
	}
	if m.stack != nil {
		for _, entry := range m.stack {
			if entry.spilled && entry.reg.Kind == MapValueOrNull && entry.reg.ID == id {
				m.cloneStack()
				for index := range m.stack {
					if m.stack[index].spilled {
						refine(&m.stack[index].reg)
					}
				}
				break
			}
		}
	}
}

func MemoryScalar(size int) Reg {
	return Value(domain.FromBits(domain.Tnum{Mask: uint64(1)<<(8*size) - 1}))
}
