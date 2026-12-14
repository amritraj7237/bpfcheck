package loader

import (
	"fmt"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
)

// Relocate prepares a copy of a program against an explicitly supplied target
// BTF. A program with no CO-RE relocations needs no target.
func Relocate(collection *ebpf.CollectionSpec, program *ebpf.ProgramSpec, target *btf.Spec) (*ebpf.ProgramSpec, error) {
	var relocations []*btf.CORERelocation
	var indices []int
	for index := range program.Instructions {
		if relocation := btf.CORERelocationMetadata(&program.Instructions[index]); relocation != nil {
			relocations = append(relocations, relocation)
			indices = append(indices, index)
		}
	}
	if len(relocations) == 0 {
		return program, nil
	}
	if target == nil || collection.Types == nil {
		return nil, fmt.Errorf("program has %d CO-RE relocations; supply the target kernel BTF with -btf", len(relocations))
	}
	fixups, err := btf.CORERelocate(relocations, []*btf.Spec{target}, collection.ByteOrder, collection.Types.TypeID)
	if err != nil {
		return nil, fmt.Errorf("CO-RE relocation: %w", err)
	}
	out := program.Copy()
	for index, instruction := range indices {
		if err := fixups[index].Apply(&out.Instructions[instruction]); err != nil {
			return nil, fmt.Errorf("CO-RE relocation at instruction %d: %w", instruction, err)
		}
	}
	return out, nil
}
