package domain

import "math/bits"

// Tnum tracks the known one bits in Value and the unknown bits in Mask.
// Value and Mask never overlap.
type Tnum struct {
	Value uint64
	Mask  uint64
}

func RangeBits(minimum, maximum uint64) Tnum {
	mask := uint64(1)<<bits.Len64(minimum^maximum) - 1
	return Tnum{minimum &^ mask, mask}
}

func (a Tnum) Contains(b Tnum) bool {
	return b.Mask&^a.Mask == 0 && (a.Value^b.Value)&^a.Mask == 0
}

func (a Tnum) Add(b Tnum) Tnum {
	value := a.Value + b.Value
	sum := value + a.Mask + b.Mask
	mask := (sum ^ value) | a.Mask | b.Mask
	return Tnum{value &^ mask, mask}
}

func (a Tnum) Sub(b Tnum) Tnum {
	value := a.Value - b.Value
	mask := ((value + a.Mask) ^ (value - b.Mask)) | a.Mask | b.Mask
	return Tnum{value &^ mask, mask}
}

func (a Tnum) And(b Tnum) Tnum {
	value := a.Value & b.Value
	return Tnum{value, (a.Value | a.Mask) & (b.Value | b.Mask) &^ value}
}

func (a Tnum) Or(b Tnum) Tnum {
	value := a.Value | b.Value
	return Tnum{value, (a.Mask | b.Mask) &^ value}
}

func (a Tnum) Xor(b Tnum) Tnum {
	mask := a.Mask | b.Mask
	return Tnum{(a.Value ^ b.Value) &^ mask, mask}
}

func (a Tnum) Lsh(shift uint) Tnum { return Tnum{a.Value << shift, a.Mask << shift} }
func (a Tnum) Rsh(shift uint) Tnum { return Tnum{a.Value >> shift, a.Mask >> shift} }

func (a Tnum) Arsh(shift uint, word bool) Tnum {
	if word {
		return Tnum{uint64(uint32(int32(a.Value) >> shift)), uint64(uint32(int32(a.Mask) >> shift))}
	}
	return Tnum{uint64(int64(a.Value) >> shift), uint64(int64(a.Mask) >> shift)}
}
