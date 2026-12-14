package state

import (
	"testing"

	"github.com/amritraj7237/bpfcheck/domain"
	"github.com/cilium/ebpf/asm"
)

func TestStateContainmentAndForkedStack(t *testing.T) {
	initial := Initial()
	outer, inner := initial, initial
	outer.Registers[asm.R0] = Value(domain.UnsignedRange(0, 100))
	inner.Registers[asm.R0] = Constant(10)
	if !outer.Contains(inner) || inner.Contains(outer) {
		t.Fatal("narrower scalar state must be contained in the wider state")
	}
	outer.WriteStack(-8, 8, Constant(0))
	if outer.Contains(inner) {
		t.Fatal("an initialized slot cannot justify pruning a state missing its initialization")
	}
	fork := outer
	fork.WriteStack(-8, 8, Constant(7))
	value, initialized, _ := outer.ReadStack(-8, 8)
	if !initialized || value.Scalar.UMax != 0 {
		t.Fatal("writing one path modified the stack of another path")
	}
}
