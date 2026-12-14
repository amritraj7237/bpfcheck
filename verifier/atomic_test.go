package verifier

import (
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
)

func TestAtomicStackOperations(t *testing.T) {
	operations := []asm.AtomicOp{
		asm.AddAtomic, asm.AndAtomic, asm.OrAtomic, asm.XorAtomic,
		asm.FetchAdd, asm.FetchAnd, asm.FetchOr, asm.FetchXor, asm.Xchg, asm.CmpXchg,
	}
	for _, size := range []asm.Size{asm.Word, asm.DWord} {
		for _, operation := range operations {
			t.Run(size.String()+"/"+operation.String(), func(t *testing.T) {
				program := &ebpf.ProgramSpec{Type: ebpf.SocketFilter, Instructions: asm.Instructions{
					asm.Mov.Imm(asm.R0, 1),
					asm.StoreMem(asm.R10, -8, asm.R0, size),
					asm.Mov.Imm(asm.R2, 2),
					operation.Mem(asm.R10, asm.R2, size, -8),
					asm.Return(),
				}}
				if result := Check("atomic", program, nil, Options{}); result.Verdict != Accept {
					t.Fatalf("unexpected verdict for aligned atomic operation: %+v", result)
				}
				program.Instructions[3] = operation.Mem(asm.R10, asm.R2, size, -7)
				if result := Check("atomic", program, nil, Options{}); result.Rule != "R008" {
					t.Fatalf("misaligned atomic operation needs R008: %+v", result)
				}
			})
		}
	}
}
