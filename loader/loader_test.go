package loader

import (
	"debug/elf"
	"encoding/binary"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/cilium/ebpf"
)

func TestLoadFixtures(t *testing.T) {
	for _, name := range []string{"valid.o", "uninitialized.o", "bad-jump.o"} {
		t.Run(name, func(t *testing.T) {
			object, err := Load(filepath.Join("..", "testdata", name))
			if err != nil {
				t.Fatal(err)
			}
			program := object.Programs["demo"]
			if !slices.Equal(Names(object, ""), []string{"demo"}) || program == nil ||
				program.Type != ebpf.SocketFilter || len(program.Instructions) == 0 {
				t.Fatalf("unexpected programs in %s: %v", name, object.Programs)
			}
		})
	}
}

func TestNames(t *testing.T) {
	object := &ebpf.CollectionSpec{Programs: map[string]*ebpf.ProgramSpec{
		"later": {}, "entry": {}, "other": {},
	}}
	for _, tt := range []struct {
		selected string
		want     []string
	}{
		{"", []string{"entry", "later", "other"}},
		{"other", []string{"other"}},
		{"missing", nil},
	} {
		if actual := Names(object, tt.selected); !slices.Equal(actual, tt.want) {
			t.Errorf("Names(%q) = %v, want %v", tt.selected, actual, tt.want)
		}
	}
}

func TestInvalidELF(t *testing.T) {
	valid, err := os.ReadFile(filepath.Join("..", "testdata", "valid.o"))
	if err != nil {
		t.Fatal(err)
	}
	hostELF := slices.Clone(valid)
	binary.LittleEndian.PutUint16(hostELF[18:], uint16(elf.EM_X86_64))
	for _, tt := range []struct {
		name string
		data []byte
	}{
		{"non-BPF ELF", hostELF},
		{"truncated ELF header", valid[:16]},
		{"truncated section table", valid[:len(valid)-16]},
		{"non-ELF file", []byte("fixture text")},
	} {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "bad.o")
			if err := os.WriteFile(path, tt.data, 0o600); err != nil {
				t.Fatal(err)
			}
			if object, err := Load(path); err == nil || object != nil {
				t.Fatalf("Load returned object %v and error %v", object, err)
			}
		})
	}
	if object, err := Load(filepath.Join(t.TempDir(), "missing.o")); err == nil || object != nil {
		t.Fatalf("missing file: object %v, error %v", object, err)
	}
}
