// Package diff compares bpfcheck verdicts with real Linux verifier verdicts.
package diff

import (
	"fmt"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
)

type Case struct {
	Source        string
	Name          string
	Program       *ebpf.ProgramSpec
	KernelProgram *ebpf.ProgramSpec
	Maps          map[string]*ebpf.MapSpec
	CheckerError  error
	Collection    *ebpf.CollectionSpec
	AttachProgram *ebpf.ProgramSpec
}

// SyntheticCorpus varies signedness, register values, memory widths and offsets,
// and branch/loop shapes. It includes passing and failing programs.
func SyntheticCorpus() []Case {
	var corpus []Case
	add := func(family string, index int, programType ebpf.ProgramType, code asm.Instructions, maps map[string]*ebpf.MapSpec) {
		name := fmt.Sprintf("%s_%02d", family, index)
		corpus = append(corpus, Case{
			Source: "synthetic", Name: name, Maps: maps,
			Program: &ebpf.ProgramSpec{Name: name, Type: programType, License: "Dual BSD/GPL", Instructions: code},
		})
	}
	for index := 0; index < 20; index++ {
		op := []asm.ALUOp{asm.Add, asm.Sub, asm.Mul, asm.Div, asm.Mod, asm.And, asm.Or, asm.Xor, asm.LSh, asm.RSh, asm.ArSh}[index%11]
		number := int32(9 + index)
		calc := op.Imm(asm.R0, int32(1+index%7))
		if index%2 != 0 {
			calc = op.Imm32(asm.R0, int32(1+index%7))
		}
		add("arith", index, ebpf.SocketFilter, asm.Instructions{asm.Mov.Imm(asm.R0, number), calc, asm.Return()}, nil)

		width := []asm.Size{asm.Byte, asm.Half, asm.Word, asm.DWord}[index%4]
		offset := int16(-(index/4 + 1) * width.Sizeof())
		readAt := offset
		if index%3 == 0 {
			readAt -= 16
		}
		add("stack", index, ebpf.SocketFilter, asm.Instructions{
			asm.Mov.Imm(asm.R3, number),
			asm.StoreMem(asm.R10, offset, asm.R3, width),
			asm.LoadMem(asm.R0, asm.R10, readAt, width), asm.Return(),
		}, nil)

		compare := []asm.JumpOp{asm.JLT, asm.JGE, asm.JSGT, asm.JSLE, asm.JNE, asm.JSet}[index%6]
		second := asm.Mov.Imm(asm.R0, 1)
		if index%4 == 0 {
			second = asm.Mov.Reg(asm.R0, asm.R5)
		}
		add("branch", index, ebpf.SocketFilter, asm.Instructions{
			asm.LoadMem(asm.R2, asm.R1, 0, asm.Word),
			{OpCode: compare.Op(asm.ImmSource), Dst: asm.R2, Constant: int64(number), Offset: 2},
			second, asm.Return(), asm.Mov.Imm(asm.R0, 0), asm.Return(),
		}, nil)

		bound := int64(2 + index%8)
		step := int32(1 + index%4)
		if index%5 == 0 {
			step = 0
		}
		add("loop", index, ebpf.SocketFilter, asm.Instructions{
			asm.Mov.Imm(asm.R6, 0), asm.Mov.Imm(asm.R0, 0), asm.Add.Imm(asm.R6, step),
			{OpCode: asm.JLT.Op(asm.ImmSource), Dst: asm.R6, Constant: bound, Offset: -2}, asm.Return(),
		}, nil)

		packetOffset := int16(index % 12)
		extent := int32(packetOffset + 1)
		if index%3 == 0 {
			extent--
		}
		add("packet", index, ebpf.XDP, asm.Instructions{
			asm.Mov.Imm(asm.R0, 2), asm.LoadMem(asm.R2, asm.R1, 0, asm.Word),
			asm.LoadMem(asm.R3, asm.R1, 4, asm.Word), asm.Mov.Reg(asm.R4, asm.R2),
			asm.Add.Imm(asm.R4, extent),
			{OpCode: asm.JGT.Op(asm.RegSource), Dst: asm.R4, Src: asm.R3, Offset: 1},
			asm.LoadMem(asm.R5, asm.R2, packetOffset, asm.Byte), asm.Return(),
		}, nil)

		mapOffset := int16(index % 2 * 4)
		if index%5 == 0 {
			mapOffset = 8
		}
		add("map", index, ebpf.SocketFilter, asm.Instructions{
			asm.StoreImm(asm.R10, -4, int64(index%8), asm.Word),
			asm.Mov.Reg(asm.R2, asm.R10), asm.Add.Imm(asm.R2, -4),
			asm.LoadMapPtr(asm.R1, 0).WithReference("counts"), asm.FnMapLookupElem.Call(),
			{OpCode: asm.JEq.Op(asm.ImmSource), Dst: asm.R0, Offset: 1},
			asm.LoadMem(asm.R0, asm.R0, mapOffset, asm.Word), asm.Return(),
		}, map[string]*ebpf.MapSpec{"counts": {Name: "counts", Type: ebpf.Array, KeySize: 4, ValueSize: 8, MaxEntries: 8}})
	}
	for index := 0; index < 12; index++ {
		mask := int64(1 << (index % 8))
		onFalse := asm.Mov.Imm(asm.R0, 0)
		if index%3 == 0 {
			onFalse = asm.Mov.Reg(asm.R0, asm.R8)
		}
		add("bit_branch", index, ebpf.SocketFilter, asm.Instructions{
			asm.LoadMem(asm.R2, asm.R1, 0, asm.Word), asm.And.Imm(asm.R2, 255),
			{OpCode: asm.JSet.Op(asm.ImmSource), Dst: asm.R2, Constant: mask, Offset: 2},
			onFalse, asm.Return(), asm.Mov.Imm(asm.R0, 1), asm.Return(),
		}, nil)
		helper := asm.FnKtimeGetNs
		if index%2 == 0 {
			helper = asm.FnGetCurrentPidTgid
		}
		code := asm.Instructions{helper.Call(), asm.Mov.Imm(asm.R0, 0), asm.Return()}
		if index%4 == 0 {
			code = asm.Instructions{asm.Mov.Imm(asm.R1, int32(index)), asm.Mov.Imm(asm.R2, 0), asm.FnMapLookupElem.Call(), asm.Return()}
		}
		add("helpers", index, ebpf.Kprobe, code, nil)
	}
	return corpus
}
