package domain

import (
	"testing"

	"github.com/cilium/ebpf/asm"
)

func TestTnumArithmetic(t *testing.T) {
	for left := uint64(0); left < 256; left += 16 {
		a := Tnum{Value: left, Mask: 15}
		for right := uint64(0); right < 256; right += 16 {
			b := Tnum{Value: right, Mask: 15}
			possible := [7]Tnum{a.Add(b), a.Sub(b), a.And(b), a.Or(b), a.Xor(b), a.Lsh(2), a.Rsh(2)}
			for x := left; x <= left+15; x++ {
				for y := right; y <= right+15; y++ {
					observed := [7]uint64{x + y, x - y, x & y, x | y, x ^ y, x << 2, x >> 2}
					for index, value := range observed {
						if !possible[index].Contains(Tnum{Value: value}) {
							t.Fatalf("operation %d omits %d for (%d,%d): %+v", index, value, x, y, possible[index])
						}
					}
				}
			}
		}
	}
}

func TestBranchRefinement(t *testing.T) {
	for _, op := range []asm.JumpOp{asm.JEq, asm.JNE, asm.JGT, asm.JGE, asm.JLT, asm.JLE, asm.JSet, asm.JSGT, asm.JSGE, asm.JSLT, asm.JSLE} {
		t.Run(op.String(), func(t *testing.T) {
			for x := int64(-8); x <= 8; x++ {
				for y := int64(-8); y <= 8; y++ {
					for _, word := range []bool{false, true} {
						for _, taken := range []bool{false, true} {
							_, _, possible := Refine(Constant(uint64(x)), Constant(uint64(y)), op, word, taken)
							if want := (evaluate(x, y, op, word) == taken); want != possible {
								t.Fatalf("%v %d %d word=%v taken=%v: got %v want %v", op, x, y, word, taken, possible, want)
							}
						}
					}
				}
			}
		})
	}
	bounded, _, possible := Refine(Unknown(), Constant(10), asm.JGT, false, false)
	if !possible || bounded.UMax != 10 || !bounded.Contains(Constant(7)) || bounded.Contains(Constant(11)) {
		t.Fatalf("unexpected false-branch interval: %+v", bounded)
	}
}

func evaluate(a, b int64, op asm.JumpOp, word bool) bool {
	x, y := uint64(a), uint64(b)
	if word {
		x, y = uint64(uint32(a)), uint64(uint32(b))
	}
	switch op {
	case asm.JEq:
		return x == y
	case asm.JNE:
		return x != y
	case asm.JGT:
		return x > y
	case asm.JGE:
		return x >= y
	case asm.JLT:
		return x < y
	case asm.JLE:
		return x <= y
	case asm.JSet:
		return x&y != 0
	case asm.JSGT:
		return a > b
	case asm.JSGE:
		return a >= b
	case asm.JSLT:
		return a < b
	case asm.JSLE:
		return a <= b
	}
	return false
}

func TestScalarContainment(t *testing.T) {
	wide := UnsignedRange(0, 255)
	middle := UnsignedRange(16, 31)
	one := Constant(21)
	if !wide.Contains(wide) || !wide.Contains(middle) || !middle.Contains(one) ||
		!wide.Contains(one) || one.Contains(middle) || middle.Contains(Constant(32)) {
		t.Fatal("scalar containment must be reflexive, transitive and sensitive to bounds")
	}
}
