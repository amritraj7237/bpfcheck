package verifier

import (
	"fmt"
	"testing"

	"github.com/amritraj7237/bpfcheck/progtypes"
	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
)

func TestPrivilegedStackReadProfiles(t *testing.T) {
	reads := []struct {
		offset int16
		width  asm.Size
	}{
		{-17, asm.Byte}, {-24, asm.DWord}, {-24, asm.Word}, {-22, asm.Half},
		{-20, asm.Byte}, {-48, asm.DWord}, {-36, asm.Word}, {-8, asm.DWord},
	}
	for _, version := range []string{"5.15", "6.1", "6.8"} {
		profile, err := progtypes.Kernel(version)
		if err != nil {
			t.Fatal(err)
		}
		for _, read := range reads {
			t.Run(fmt.Sprintf("%s/%d/%s", version, read.offset, read.width), func(t *testing.T) {
				prog := &ebpf.ProgramSpec{Type: ebpf.SocketFilter, Instructions: asm.Instructions{
					asm.LoadMem(asm.R2, asm.R10, read.offset, read.width),
					asm.Mov.Imm(asm.R0, 0), asm.Return(),
				}}
				for _, privileged := range []bool{false, true} {
					result := Check("stack", prog, nil, Options{Profile: profile, Privileged: privileged})
					if privileged && version != "5.15" {
						if result.Verdict != Accept {
							t.Fatalf("privileged mode rejected an in-bounds direct read: %+v", result)
						}
					} else if result.Verdict != Reject || result.Rule != "R004" {
						t.Fatalf("expected R004 for the strict stack read: %+v", result)
					}
				}
			})
		}
	}
}

func TestPrivilegedStackValueRemainsUnknown(t *testing.T) {
	prog := &ebpf.ProgramSpec{Type: ebpf.SocketFilter, Instructions: asm.Instructions{
		asm.LoadMem(asm.R2, asm.R10, -8, asm.DWord),
		{OpCode: asm.JEq.Op(asm.ImmSource), Dst: asm.R2, Offset: 2},
		asm.Mov.Reg(asm.R0, asm.R3), asm.Return(),
		asm.Mov.Imm(asm.R0, 0), asm.Return(),
	}}
	result := Check("stack", prog, nil, Options{Privileged: true})
	if result.Verdict != Reject || result.Rule != "R001" {
		t.Fatalf("privileged read must retain both feasible branches: %+v", result)
	}
}
