// Package cfg builds control flow over raw BPF instruction slots.
package cfg

import (
	"fmt"

	"github.com/cilium/ebpf/asm"
)

const SlotSize = 8

type Node struct {
	Instruction asm.Instruction
	PC          int
	Next        int
	Target      int
	Incoming    int
	LoopHeader  bool
}

type Block struct {
	First, Last int
}

type Graph struct {
	Nodes  []Node
	Blocks []Block
}

type Issue struct {
	PC     int
	Reason string
	Path   []int
}

func Build(instructions asm.Instructions) (Graph, *Issue) {
	graph := Graph{Nodes: make([]Node, len(instructions))}
	if len(instructions) == 0 {
		return graph, nil
	}
	byPC := make(map[int]int, len(instructions))
	pc := 0
	for index, inst := range instructions {
		byPC[pc] = index
		graph.Nodes[index] = Node{Instruction: inst, PC: pc, Next: -1, Target: -1}
		pc += int(inst.Size() / SlotSize)
	}
	var invalid *Issue
	leaders := make([]bool, len(instructions))
	leaders[0] = true
	for index := range graph.Nodes {
		node := &graph.Nodes[index]
		inst := node.Instruction
		jump := inst.OpCode.JumpOp()
		nextPC := node.PC + int(inst.Size()/SlotSize)
		if index+1 < len(instructions) && jump != asm.Exit && jump != asm.Ja {
			node.Next = index + 1
			graph.Nodes[index+1].Incoming++
		}
		if jump == asm.InvalidJumpOp || jump == asm.Call || jump == asm.Exit {
			if jump == asm.Exit && index+1 < len(instructions) {
				leaders[index+1] = true
			}
			continue
		}
		offset := int(inst.Offset)
		if jump == asm.Ja && inst.OpCode.Class() == asm.Jump32Class {
			offset = int(inst.Constant)
		}
		target, ok := byPC[nextPC+offset]
		if !ok {
			if invalid == nil {
				invalid = &Issue{PC: node.PC, Reason: fmt.Sprintf("jump target %d is not an instruction boundary in this program", nextPC+offset)}
			}
			continue
		}
		node.Target = target
		graph.Nodes[target].Incoming++
		leaders[target] = true
		if target <= index {
			graph.Nodes[target].LoopHeader = true
		}
		if index+1 < len(instructions) {
			leaders[index+1] = true
		}
	}
	for index, leader := range leaders {
		if leader {
			graph.Blocks = append(graph.Blocks, Block{First: index, Last: index})
		} else {
			graph.Blocks[len(graph.Blocks)-1].Last = index
		}
	}
	parents := graph.parents()
	if invalid != nil {
		if index := byPC[invalid.PC]; parents[index] != -2 {
			for ; index >= 0; index = parents[index] {
				invalid.Path = append(invalid.Path, graph.Nodes[index].PC)
			}
		}
		for left, right := 0, len(invalid.Path)-1; left < right; left, right = left+1, right-1 {
			invalid.Path[left], invalid.Path[right] = invalid.Path[right], invalid.Path[left]
		}
		return graph, invalid
	}
	for index, parent := range parents {
		if parent == -2 {
			return graph, &Issue{PC: graph.Nodes[index].PC, Reason: "no control-flow path reaches this instruction"}
		}
	}
	return graph, nil
}

func (graph Graph) parents() []int {
	parents := make([]int, len(graph.Nodes))
	for index := range parents {
		parents[index] = -2
	}
	parents[0] = -1
	queue := []int{0}
	for len(queue) > 0 {
		index := queue[0]
		queue = queue[1:]
		node := graph.Nodes[index]
		for _, edge := range [2]int{node.Next, node.Target} {
			if edge >= 0 && parents[edge] == -2 {
				parents[edge] = index
				queue = append(queue, edge)
			}
		}
	}
	return parents
}
