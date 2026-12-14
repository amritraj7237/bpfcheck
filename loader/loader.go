// Package loader reads BPF ELF objects without loading programs into the kernel.
package loader

import (
	"fmt"
	"io"
	"os"
	"slices"

	"github.com/cilium/ebpf"
)

const MaxObjectBytes = 32 << 20

func Load(path string) (*ebpf.CollectionSpec, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > MaxObjectBytes {
		return nil, fmt.Errorf("expected a regular ELF object of at most %d MiB", MaxObjectBytes>>20)
	}
	return ebpf.LoadCollectionSpecFromReader(io.NewSectionReader(file, 0, info.Size()))
}

func Names(collection *ebpf.CollectionSpec, selected string) []string {
	var names []string
	for name := range collection.Programs {
		if selected == "" || name == selected {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	return names
}
