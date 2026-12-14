package verifier

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"testing"

	"github.com/amritraj7237/bpfcheck/progtypes"
	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
)

func TestGeneratedStraightLineSoundness(t *testing.T) {
	random := rand.New(rand.NewPCG(3, 19))
	accepted := 0
	for programIndex := 0; programIndex < 48; programIndex++ {
		operations := []asm.ALUOp{asm.Add, asm.Sub, asm.Xor, asm.And}
		op := operations[random.IntN(len(operations))]
		immediate := int32(random.Uint32())
		width := []asm.Size{asm.Byte, asm.Half, asm.Word, asm.DWord}[random.IntN(4)]
		offset := int16(-width.Sizeof() * (random.IntN(10) + 1))
		readAt := offset
		if programIndex%4 == 0 {
			readAt = offset - 32
		}
		code := asm.Instructions{
			asm.LoadMem(asm.R2, asm.R1, 0, asm.Word), asm.Mov.Reg(asm.R3, asm.R2),
			op.Imm(asm.R3, immediate), asm.StoreMem(asm.R10, offset, asm.R3, width),
			asm.LoadMem(asm.R0, asm.R10, readAt, width), asm.Return(),
		}
		result := Check("straight", &ebpf.ProgramSpec{Type: ebpf.SocketFilter, Instructions: code}, nil, Options{})
		if result.Verdict != Accept {
			continue
		}
		accepted++
		for input := 0; input < 1000; input++ {
			if !executeConcrete(code, random.Uint32()) {
				t.Fatalf("accepted program %d failed a concrete execution", programIndex)
			}
		}
	}
	if accepted < 24 || accepted >= 48 {
		t.Fatalf("expected both safe and unsafe generated programs; accepted %d/48", accepted)
	}
}

func executeConcrete(code asm.Instructions, input uint32) bool {
	var registers [11]uint64
	var memory [512]byte
	var initialized [512]bool
	for _, instruction := range code {
		op := instruction.OpCode
		switch op.Class() {
		case asm.ALU64Class:
			right := uint64(instruction.Constant)
			if op.Source() == asm.RegSource {
				right = registers[instruction.Src]
			}
			value := &registers[instruction.Dst]
			switch op.ALUOp() {
			case asm.Mov:
				*value = right
			case asm.Add:
				*value += right
			case asm.Sub:
				*value -= right
			case asm.Xor:
				*value ^= right
			case asm.And:
				*value &= right
			default:
				return false
			}
		case asm.LdXClass, asm.StXClass:
			if instruction.Src == asm.R1 && op.Class() == asm.LdXClass {
				registers[instruction.Dst] = uint64(input)
				continue
			}
			start, width := 512+int(instruction.Offset), op.Size().Sizeof()
			if start < 0 || start+width > 512 || start%width != 0 {
				return false
			}
			if op.Class() == asm.StXClass {
				for i := range width {
					memory[start+i] = byte(registers[instruction.Src] >> (i * 8))
					initialized[start+i] = true
				}
			} else {
				var value uint64
				for i := range width {
					if !initialized[start+i] {
						return false
					}
					value |= uint64(memory[start+i]) << (i * 8)
				}
				registers[instruction.Dst] = value
			}
		default:
			return op.JumpOp() == asm.Exit
		}
	}
	return false
}

func TestKernelProfileInstructionGate(t *testing.T) {
	code := asm.Instructions{
		{OpCode: asm.OpCode(asm.Jump32Class)}, asm.Mov.Imm(asm.R0, 0), asm.Return(),
	}
	for version, expected := range map[string]string{"5.15": Reject, "6.1": Reject, "6.8": Accept} {
		profile, err := progtypes.Kernel(version)
		if err != nil {
			t.Fatal(err)
		}
		result := Check("wide_jump", &ebpf.ProgramSpec{Type: ebpf.SocketFilter, Instructions: code}, nil, Options{Profile: profile})
		if result.Verdict != expected {
			t.Fatalf("profile %s: got %+v, want %s", version, result, expected)
		}
	}
}

func FuzzInstructions(f *testing.F) {
	f.Add([]byte{0xb7, 0, 0, 0, 0, 0, 0, 0, 0x95, 0, 0, 0, 0, 0, 0, 0})
	f.Add([]byte{0x05, 0, 0xff, 0xff, 0, 0, 0, 0})
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 4096 {
			return
		}
		var code asm.Instructions
		input := bytes.NewReader(data)
		for input.Len() > 0 {
			var instruction asm.Instruction
			if err := instruction.Unmarshal(input, binary.LittleEndian, ""); err != nil {
				return
			}
			code = append(code, instruction)
		}
		result := Check("bytes", &ebpf.ProgramSpec{Type: ebpf.SocketFilter, Instructions: code}, nil, Options{})
		if result.Processed > MaxInstructions {
			t.Fatal("instruction budget exceeded")
		}
	})
}

func BenchmarkInstructions(b *testing.B) {
	for _, size := range []int{100, 1000, 10000} {
		b.Run(fmt.Sprint(size), func(b *testing.B) {
			code := make(asm.Instructions, size)
			code[0] = asm.Mov.Imm(asm.R0, 0)
			for index := 1; index < size-1; index++ {
				code[index] = asm.Add.Imm(asm.R0, 1)
			}
			code[size-1] = asm.Return()
			program := &ebpf.ProgramSpec{Type: ebpf.SocketFilter, Instructions: code}
			b.ReportAllocs()
			b.ResetTimer()
			for range b.N {
				if result := Check("benchmark", program, nil, Options{}); result.Verdict != Accept {
					b.Fatalf("unexpected benchmark result: %+v", result)
				}
			}
		})
	}
}
