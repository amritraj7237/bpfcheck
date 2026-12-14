package cfg

import (
	"slices"
	"strings"
	"testing"

	"github.com/cilium/ebpf/asm"
)

func TestControlFlow(t *testing.T) {
	conditional := asm.JEq.Op(asm.ImmSource)
	shortJump := asm.Ja.Op(asm.ImmSource)
	longJump := asm.OpCode(asm.Jump32Class)
	tests := []struct {
		name    string
		code    asm.Instructions
		blocks  []Block
		pcs     []int
		targets []int
		headers []int
	}{
		{
			name: "split a diamond and join at the last block",
			code: asm.Instructions{
				{OpCode: conditional, Offset: 2}, asm.Mov.Imm(asm.R0, 1),
				{OpCode: shortJump, Offset: 1}, asm.Mov.Imm(asm.R0, 2), asm.Return(),
			},
			blocks: []Block{{0, 0}, {1, 2}, {3, 3}, {4, 4}},
			pcs:    []int{0, 1, 2, 3, 4}, targets: []int{3, -1, 4, -1, -1},
		},
		{
			name: "decode a 32-bit comparison and a 6.8 long jump over a wide immediate",
			code: asm.Instructions{
				{OpCode: asm.OpCode(asm.Jump32Class) | conditional&^7, Offset: 1},
				{OpCode: longJump, Constant: 2}, asm.LoadImm(asm.R0, 65536, asm.DWord), asm.Return(),
			},
			blocks: []Block{{0, 0}, {1, 1}, {2, 2}, {3, 3}},
			pcs:    []int{0, 1, 2, 4}, targets: []int{2, 3, -1, -1},
		},
		{
			name: "mark the back edge destination",
			code: asm.Instructions{
				asm.Mov.Imm(asm.R0, 0), asm.Add.Imm(asm.R0, 1),
				{OpCode: conditional, Offset: -2}, asm.Return(),
			},
			blocks: []Block{{0, 0}, {1, 2}, {3, 3}},
			pcs:    []int{0, 1, 2, 3}, targets: []int{-1, -1, 1, -1}, headers: []int{1},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			graph, issue := Build(tt.code)
			if issue != nil || !slices.Equal(graph.Blocks, tt.blocks) {
				t.Fatalf("blocks = %+v, issue = %+v; want %+v", graph.Blocks, issue, tt.blocks)
			}
			var pcs, targets, headers []int
			for _, node := range graph.Nodes {
				pcs = append(pcs, node.PC)
				targets = append(targets, node.Target)
				if node.LoopHeader {
					headers = append(headers, node.PC)
				}
			}
			if !slices.Equal(pcs, tt.pcs) || !slices.Equal(targets, tt.targets) || !slices.Equal(headers, tt.headers) {
				t.Fatalf("PCs %v, targets %v, headers %v; want %v, %v, %v", pcs, targets, headers, tt.pcs, tt.targets, tt.headers)
			}
		})
	}
}

func TestInvalidControlFlow(t *testing.T) {
	shortJump := asm.Ja.Op(asm.ImmSource)
	tests := []struct {
		name, reason string
		code         asm.Instructions
		pc           int
		path         []int
	}{
		{"middle of wide instruction", "instruction boundary", asm.Instructions{{OpCode: shortJump, Offset: 1}, asm.LoadImm(asm.R0, 0, asm.DWord), asm.Return()}, 0, []int{0}},
		{"jump before entry", "jump target -1", asm.Instructions{asm.Mov.Imm(asm.R0, 0), {OpCode: shortJump, Offset: -3}}, 1, []int{0, 1}},
		{"unreachable tail", "no control-flow path", asm.Instructions{asm.Return(), asm.Return()}, 1, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, issue := Build(tt.code)
			if issue == nil || issue.PC != tt.pc || !strings.Contains(issue.Reason, tt.reason) || !slices.Equal(issue.Path, tt.path) {
				t.Fatalf("unexpected issue: %+v", issue)
			}
		})
	}
	graph, issue := Build(nil)
	if issue != nil || len(graph.Nodes) != 0 || len(graph.Blocks) != 0 {
		t.Fatalf("empty program: %+v, issue %+v", graph, issue)
	}
}
