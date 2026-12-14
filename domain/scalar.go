package domain

import (
	"math"
	"math/bits"

	"github.com/cilium/ebpf/asm"
)

// Scalar describes a machine integer with both signed and unsigned bounds.
type Scalar struct {
	Bits       Tnum
	UMin, UMax uint64
	SMin, SMax int64
}

func Constant(value uint64) Scalar { return FromBits(Tnum{Value: value}) }
func Unknown() Scalar              { return FromBits(Tnum{Mask: math.MaxUint64}) }

func UnsignedRange(minimum, maximum uint64) Scalar {
	scalar := FromBits(RangeBits(minimum, maximum))
	scalar.UMin, scalar.UMax = minimum, maximum
	return scalar.sync()
}

func FromBits(known Tnum) Scalar {
	s := Scalar{Bits: known, UMin: known.Value, UMax: known.Value | known.Mask}
	const sign = uint64(1) << 63
	if known.Mask&sign == 0 {
		s.SMin, s.SMax = int64(s.UMin), int64(s.UMax)
	} else {
		s.SMin, s.SMax = int64(known.Value|sign), int64(s.UMax&^sign)
	}
	return s
}

func (s Scalar) Constant() (uint64, bool) { return s.UMin, s.UMin == s.UMax }

func (s Scalar) Contains(other Scalar) bool {
	return s.UMin <= other.UMin && s.UMax >= other.UMax &&
		s.SMin <= other.SMin && s.SMax >= other.SMax && s.Bits.Contains(other.Bits)
}

func (s Scalar) Word() Scalar {
	t := FromBits(Tnum{uint64(uint32(s.Bits.Value)), uint64(uint32(s.Bits.Mask))})
	if s.UMin>>32 == s.UMax>>32 {
		t.UMin = max(t.UMin, uint64(uint32(s.UMin)))
		t.UMax = min(t.UMax, uint64(uint32(s.UMax)))
	}
	return t.sync()
}

func (s Scalar) sync() Scalar {
	s.UMin = max(s.UMin, s.Bits.Value)
	s.UMax = min(s.UMax, s.Bits.Value|s.Bits.Mask)
	if s.SMin >= 0 || s.SMax < 0 {
		s.UMin = max(s.UMin, uint64(s.SMin))
		s.UMax = min(s.UMax, uint64(s.SMax))
	}
	if s.UMin <= s.UMax {
		r := RangeBits(s.UMin, s.UMax)
		if (r.Value^s.Bits.Value)&^(r.Mask|s.Bits.Mask) != 0 {
			s.UMin, s.UMax = 1, 0
			return s
		}
		s.Bits = Tnum{r.Value | s.Bits.Value, r.Mask & s.Bits.Mask}
		s.UMin = max(s.UMin, s.Bits.Value)
		s.UMax = min(s.UMax, s.Bits.Value|s.Bits.Mask)
		if int64(s.UMin) <= int64(s.UMax) {
			s.SMin = max(s.SMin, int64(s.UMin))
			s.SMax = min(s.SMax, int64(s.UMax))
		}
	}
	return s
}

func (s Scalar) possible() bool { return s.UMin <= s.UMax && s.SMin <= s.SMax }

// ALU computes a conservative result for supported scalar ALU instructions.
func ALU(op asm.ALUOp, a, b Scalar, word bool) Scalar {
	if word {
		a, b = a.Word(), b.Word()
	}
	out := Unknown()
	switch op {
	case asm.Mov:
		out = b
	case asm.Add:
		out = FromBits(a.Bits.Add(b.Bits))
		high, carry := bits.Add64(a.UMax, b.UMax, 0)
		if carry == 0 {
			out.UMin, out.UMax = a.UMin+b.UMin, high
		}
	case asm.Sub:
		out = FromBits(a.Bits.Sub(b.Bits))
		if a.UMin >= b.UMax {
			out.UMin, out.UMax = a.UMin-b.UMax, a.UMax-b.UMin
		}
	case asm.Neg:
		out = FromBits(Tnum{}.Sub(a.Bits))
	case asm.And:
		out = FromBits(a.Bits.And(b.Bits))
	case asm.Or:
		out = FromBits(a.Bits.Or(b.Bits))
	case asm.Xor:
		out = FromBits(a.Bits.Xor(b.Bits))
	case asm.Mul:
		if av, known := a.Constant(); known {
			if bv, known := b.Constant(); known {
				out = Constant(av * bv)
				break
			}
		}
		if high, low := bits.Mul64(a.UMax, b.UMax); high == 0 {
			out = UnsignedRange(a.UMin*b.UMin, low)
		}
	case asm.Div, asm.Mod:
		if b.UMin > 0 {
			if op == asm.Div {
				out = UnsignedRange(a.UMin/b.UMax, a.UMax/b.UMin)
			} else if av, ak := a.Constant(); ak && b.UMin == b.UMax {
				out = Constant(av % b.UMin)
			} else {
				out = UnsignedRange(0, min(a.UMax, b.UMax-1))
			}
		} else if op == asm.Div && b.UMax == 0 {
			out = Constant(0)
		} else if op == asm.Mod {
			out = UnsignedRange(0, a.UMax)
		}
	case asm.LSh, asm.RSh, asm.ArSh:
		if shift, known := b.Constant(); known {
			width := uint64(64)
			if word {
				width = 32
			}
			amount := uint(shift % width)
			switch op {
			case asm.LSh:
				out = FromBits(a.Bits.Lsh(amount))
			case asm.RSh:
				out = FromBits(a.Bits.Rsh(amount))
			case asm.ArSh:
				out = FromBits(a.Bits.Arsh(amount, word))
			}
		}
	}
	out = out.sync()
	if word {
		return out.Word()
	}
	return out
}

// Refine narrows a pair of scalars along either outcome of a BPF comparison.
func Refine(a, b Scalar, op asm.JumpOp, word, taken bool) (Scalar, Scalar, bool) {
	originalA, originalB := a, b
	if word {
		a, b = a.Word(), b.Word()
	}
	if op == asm.JSet {
		overlap := a.Bits.And(b.Bits)
		return originalA, originalB, (taken && overlap.Value|overlap.Mask != 0) || (!taken && overlap.Value == 0)
	}
	if !taken {
		op = invert(op)
	}
	switch op {
	case asm.JEq:
		if (a.Bits.Value^b.Bits.Value)&^(a.Bits.Mask|b.Bits.Mask) != 0 {
			return a, b, false
		}
		t := Tnum{a.Bits.Value | b.Bits.Value, a.Bits.Mask & b.Bits.Mask}
		a = Scalar{t, max(a.UMin, b.UMin), min(a.UMax, b.UMax), max(a.SMin, b.SMin), min(a.SMax, b.SMax)}
		b = a
	case asm.JNE:
		if a.UMin == a.UMax && a.UMin == b.UMin && b.UMin == b.UMax {
			return a, b, false
		}
		a, b = excludeConstant(a, b), excludeConstant(b, a)
	case asm.JLT, asm.JLE:
		a, b = unsignedLess(a, b, op == asm.JLT)
	case asm.JGT, asm.JGE:
		b, a = unsignedLess(b, a, op == asm.JGT)
	case asm.JSLT, asm.JSLE:
		a, b = signedLess(a, b, op == asm.JSLT, word)
	case asm.JSGT, asm.JSGE:
		b, a = signedLess(b, a, op == asm.JSGT, word)
	}
	a, b = a.sync(), b.sync()
	possible := a.possible() && b.possible()
	if word && originalA.UMax > math.MaxUint32 {
		a = originalA
	}
	if word && originalB.UMax > math.MaxUint32 {
		b = originalB
	}
	return a, b, possible
}

func excludeConstant(s, other Scalar) Scalar {
	if value, known := other.Constant(); known {
		if s.UMin == value && s.UMin < s.UMax {
			s.UMin++
		}
		if s.UMax == value && s.UMin < s.UMax {
			s.UMax--
		}
	}
	return s
}

func unsignedLess(a, b Scalar, strict bool) (Scalar, Scalar) {
	if strict && (b.UMax == 0 || a.UMin == math.MaxUint64) {
		a.UMin, a.UMax = 1, 0
		return a, b
	}
	if strict {
		a.UMax, b.UMin = min(a.UMax, b.UMax-1), max(b.UMin, a.UMin+1)
	} else {
		a.UMax, b.UMin = min(a.UMax, b.UMax), max(b.UMin, a.UMin)
	}
	return a, b
}

func signedLess(a, b Scalar, strict, word bool) (Scalar, Scalar) {
	alo, ahi := signedBounds(a, word)
	blo, bhi := signedBounds(b, word)
	if strict && (bhi == math.MinInt64 || alo == math.MaxInt64) {
		a.UMin, a.UMax = 1, 0
		return a, b
	}
	if strict {
		ahi, blo = min(ahi, bhi-1), max(blo, alo+1)
	} else {
		ahi, blo = min(ahi, bhi), max(blo, alo)
	}
	return narrowSigned(a, alo, ahi, word), narrowSigned(b, blo, bhi, word)
}

func signedBounds(s Scalar, word bool) (int64, int64) {
	if !word {
		return s.SMin, s.SMax
	}
	if s.UMin < 1<<31 && s.UMax >= 1<<31 {
		return math.MinInt32, math.MaxInt32
	}
	return int64(int32(s.UMin)), int64(int32(s.UMax))
}

func narrowSigned(s Scalar, low, high int64, word bool) Scalar {
	if low > high {
		s.UMin, s.UMax = 1, 0
	} else if !word {
		s.SMin, s.SMax = low, high
	} else if low >= 0 || high < 0 {
		s.UMin, s.UMax = max(s.UMin, uint64(uint32(low))), min(s.UMax, uint64(uint32(high)))
	}
	return s
}

func invert(op asm.JumpOp) asm.JumpOp {
	switch op {
	case asm.JEq:
		return asm.JNE
	case asm.JNE:
		return asm.JEq
	case asm.JLT:
		return asm.JGE
	case asm.JLE:
		return asm.JGT
	case asm.JGT:
		return asm.JLE
	case asm.JGE:
		return asm.JLT
	case asm.JSLT:
		return asm.JSGE
	case asm.JSLE:
		return asm.JSGT
	case asm.JSGT:
		return asm.JSLE
	case asm.JSGE:
		return asm.JSLT
	}
	return op
}
