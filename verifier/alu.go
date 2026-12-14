package verifier

import (
	"math"
	"math/bits"

	"github.com/amritraj7237/bpfcheck/domain"
	"github.com/amritraj7237/bpfcheck/state"
	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
)

func (c checker) alu(inst asm.Instruction, machine *state.Machine) *failure {
	if fault := writable(inst.Dst); fault != nil {
		return fault
	}
	op := inst.OpCode.ALUOp()
	word := inst.OpCode.Class() == asm.ALUClass
	right := state.Constant(0)
	if op != asm.Neg && op != asm.Swap {
		var fault *failure
		right, fault = source(inst, *machine)
		if fault != nil {
			return fault
		}
	}
	if op == asm.Mov {
		if inst.Offset != 0 {
			return unsupported("MOV with a nonzero offset, including address-space casts, is outside the selected Linux profiles")
		}
		if word {
			number, ok := right.Number()
			if !ok {
				return deny("R008", "a 32-bit move cannot preserve a pointer")
			}
			right = state.Value(number.Word())
		}
		machine.Registers[inst.Dst] = right
		return nil
	}
	if op == asm.MovSX8 || op == asm.MovSX16 || op == asm.MovSX32 {
		if !c.options.Profile.ISA4 {
			return unsupported("sign-extending moves are outside the selected %s profile", c.options.Profile.Version)
		}
		number, ok := right.Number()
		if !ok {
			return deny("R008", "a sign-extending move cannot operate on a pointer")
		}
		width := uint(8)
		if op == asm.MovSX16 {
			width = 16
		}
		if op == asm.MovSX32 {
			width = 32
		}
		machine.Registers[inst.Dst] = signExtend(number, width, word)
		return nil
	}
	left, fault := read(*machine, inst.Dst)
	if fault != nil {
		return fault
	}
	a, aNumeric := left.Number()
	b, bNumeric := right.Number()
	if !aNumeric || !bNumeric {
		if c.options.Privileged && !c.options.Unprivileged && op == asm.Sub &&
			left.Kind == state.PacketEnd && right.Kind == state.Packet {
			// The privileged kernel treats the packet length as an unknown scalar.
			machine.Registers[inst.Dst] = state.Value(domain.Unknown())
			return nil
		}
		if !word && op == asm.Add && aNumeric {
			left, right = right, left
			b, bNumeric = a, true
		}
		if word || !bNumeric || (op != asm.Add && op != asm.Sub) {
			return deny("R008", "%s cannot combine %s and %s", op, left, right)
		}
		if left.Kind == state.Context && (c.program.Type != ebpf.TracePoint || !c.options.Privileged || c.options.Unprivileged) {
			return deny("R008", "the %s pointer cannot be adjusted by this offset range", left)
		}
		updated, ok := offsetPointer(left, b, op == asm.Sub)
		if !ok {
			return deny("R008", "the %s pointer cannot be adjusted by this offset range", left)
		}
		machine.Registers[inst.Dst] = updated
		return nil
	}
	switch op {
	case asm.Add, asm.Sub, asm.Mul, asm.Div, asm.Mod, asm.And, asm.Or, asm.Xor, asm.LSh, asm.RSh, asm.ArSh, asm.Neg:
		if inst.OpCode.Source() == asm.ImmSource {
			if (op == asm.Div || op == asm.Mod) && inst.Constant == 0 {
				return unsupported("%s with an immediate zero divisor is invalid", op)
			}
			if op == asm.LSh || op == asm.RSh || op == asm.ArSh {
				width := int64(64)
				if word {
					width = 32
				}
				if inst.Constant < 0 || inst.Constant >= width {
					return unsupported("shift count is outside the instruction width")
				}
			}
		}
		machine.Registers[inst.Dst] = state.Value(domain.ALU(op, a, b, word))
	case asm.SDiv, asm.SMod:
		if !c.options.Profile.ISA4 {
			return unsupported("signed division and modulo are outside the selected %s profile", c.options.Profile.Version)
		}
		if inst.OpCode.Source() == asm.ImmSource && inst.Constant == 0 {
			return unsupported("%s with an immediate zero divisor is invalid", op)
		}
		machine.Registers[inst.Dst] = state.Value(signedALU(op, a, b, word))
	case asm.Swap:
		result, ok := swap(inst, a)
		if !ok {
			return unsupported("invalid byte-order conversion width %d", inst.Constant)
		}
		machine.Registers[inst.Dst] = state.Value(result)
	default:
		return unsupported("ALU operation %s is outside the modeled instruction set", op)
	}
	return nil
}

func signExtend(number domain.Scalar, width uint, word bool) state.Reg {
	shift := 64 - width
	result := domain.FromBits(number.Bits.Lsh(shift).Arsh(shift, false))
	if word {
		result = result.Word()
	}
	return state.Value(result)
}

func signedALU(op asm.ALUOp, a, b domain.Scalar, word bool) domain.Scalar {
	x, xKnown := a.Constant()
	y, yKnown := b.Constant()
	if !xKnown || !yKnown {
		if word {
			return domain.Unknown().Word()
		}
		return domain.Unknown()
	}
	left, right := int64(x), int64(y)
	if word {
		left, right = int64(int32(x)), int64(int32(y))
	}
	var result int64
	if op == asm.SMod {
		result = left
		if right != 0 {
			result = left % right
		}
	} else if right != 0 {
		result = left / right
	}
	if word {
		return domain.Constant(uint64(uint32(result)))
	}
	return domain.Constant(uint64(result))
}

func swap(inst asm.Instruction, value domain.Scalar) (domain.Scalar, bool) {
	v, mask := value.Bits.Value, value.Bits.Mask
	reverse := inst.OpCode.Endianness() == asm.BE || inst.OpCode.Class() == asm.ALU64Class
	switch inst.Constant {
	case 16:
		v, mask = v&math.MaxUint16, mask&math.MaxUint16
		if reverse {
			v, mask = uint64(bits.ReverseBytes16(uint16(v))), uint64(bits.ReverseBytes16(uint16(mask)))
		}
	case 32:
		v, mask = v&math.MaxUint32, mask&math.MaxUint32
		if reverse {
			v, mask = uint64(bits.ReverseBytes32(uint32(v))), uint64(bits.ReverseBytes32(uint32(mask)))
		}
	case 64:
		if reverse {
			v, mask = bits.ReverseBytes64(v), bits.ReverseBytes64(mask)
		}
	default:
		return domain.Scalar{}, false
	}
	return domain.FromBits(domain.Tnum{Value: v, Mask: mask}), true
}

func offsetPointer(pointer state.Reg, amount domain.Scalar, subtract bool) (state.Reg, bool) {
	switch pointer.Kind {
	case state.Stack, state.MapValue, state.Packet, state.Memory, state.Context:
	default:
		return pointer, false
	}
	const limit = int64(1 << 29)
	if amount.SMin <= -limit || amount.SMax >= limit ||
		(pointer.Kind == state.Stack && amount.SMin != amount.SMax) {
		return pointer, false
	}
	minimum, maximum := amount.SMin, amount.SMax
	if subtract {
		minimum, maximum = -maximum, -minimum
	}
	pointer.Min += minimum
	pointer.Max += maximum
	return pointer, pointer.Min > -limit && pointer.Max < limit
}

func (c checker) load(inst asm.Instruction, machine *state.Machine) *failure {
	if inst.OpCode.IsDWordLoad() {
		if fault := writable(inst.Dst); fault != nil {
			return fault
		}
		switch inst.Src {
		case 0:
			machine.Registers[inst.Dst] = state.Constant(uint64(inst.Constant))
		case asm.PseudoMapFD, asm.PseudoMapValue:
			name := inst.Reference()
			if c.maps[name] == nil {
				return unsupported("map relocation %q has no map specification", name)
			}
			reg := state.Reg{Kind: state.Map, MapName: name}
			if inst.Src == asm.PseudoMapValue {
				offset := int64(uint64(inst.Constant) >> 32)
				reg.Kind, reg.Min, reg.Max = state.MapValue, offset, offset
			}
			machine.Registers[inst.Dst] = reg
		default:
			return unsupported("wide immediate source %d is outside the modeled relocations", inst.Src)
		}
		return nil
	}
	mode := inst.OpCode.Mode()
	size := inst.OpCode.Size().Sizeof()
	if c.program.Type != ebpf.SocketFilter || (mode != asm.AbsMode && mode != asm.IndMode) || size < 1 || size > 4 {
		return unsupported("load opcode %s is outside the modeled instruction set", inst.OpCode)
	}
	if machine.Registers[asm.R6].Kind != state.Context {
		return deny("R009", "legacy packet loads require the socket context in R6")
	}
	if mode == asm.IndMode {
		index, fault := read(*machine, inst.Src)
		if fault != nil {
			return fault
		}
		if _, scalar := index.Number(); !scalar {
			return deny("R008", "the legacy packet index must be a scalar")
		}
	}
	for reg := asm.R1; reg <= asm.R5; reg++ {
		machine.Registers[reg] = state.Reg{}
	}
	machine.Registers[asm.R0] = state.MemoryScalar(size)
	return nil
}
