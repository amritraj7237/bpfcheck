// Command testdata generates the sample ELF objects. Run it from the repository root.
package main

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"log"
	"os"
	"path/filepath"
	"strings"

	"github.com/cilium/ebpf/asm"
)

func main() {
	fixtures := map[string]asm.Instructions{
		"valid.o":         {asm.Mov.Imm(asm.R0, 0), asm.Return()},
		"uninitialized.o": {asm.Mov.Reg(asm.R0, asm.R2), asm.Return()},
		"bad-jump.o":      {{OpCode: asm.Ja.Op(asm.ImmSource), Offset: 8}, asm.Return()},
	}
	for name, instructions := range fixtures {
		var code bytes.Buffer
		if err := instructions.Marshal(&code, binary.LittleEndian); err != nil {
			log.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join("testdata", name), object(code.Bytes()), 0o644); err != nil {
			log.Fatal(err)
		}
	}
}

func object(code []byte) []byte {
	const sectionNames = "\x00socket\x00license\x00.strtab\x00.symtab\x00.shstrtab\x00"
	const symbolNames = "\x00demo\x00"
	var file bytes.Buffer
	var header elf.Header64
	file.Write(make([]byte, binary.Size(header)))
	sections := []elf.Section64{{}}
	appendSection := func(name string, kind elf.SectionType, flags elf.SectionFlag, align uint64, content []byte) {
		for uint64(file.Len())%align != 0 {
			file.WriteByte(0)
		}
		sections = append(sections, elf.Section64{
			Name: uint32(strings.Index(sectionNames, name+"\x00")), Type: uint32(kind), Flags: uint64(flags),
			Off: uint64(file.Len()), Size: uint64(len(content)), Addralign: align,
		})
		file.Write(content)
	}
	appendSection("socket", elf.SHT_PROGBITS, elf.SHF_ALLOC|elf.SHF_EXECINSTR, 8, code)
	appendSection("license", elf.SHT_PROGBITS, elf.SHF_ALLOC, 1, []byte("Apache-2.0\x00"))
	appendSection(".strtab", elf.SHT_STRTAB, 0, 1, []byte(symbolNames))
	var symbols bytes.Buffer
	write(&symbols, elf.Sym64{})
	write(&symbols, elf.Sym64{Name: 1, Info: elf.ST_INFO(elf.STB_GLOBAL, elf.STT_FUNC), Shndx: 1, Size: uint64(len(code))})
	appendSection(".symtab", elf.SHT_SYMTAB, 0, 8, symbols.Bytes())
	sections[4].Link = 3
	sections[4].Info = 1
	sections[4].Entsize = uint64(binary.Size(elf.Sym64{}))
	appendSection(".shstrtab", elf.SHT_STRTAB, 0, 1, []byte(sectionNames))
	for file.Len()%8 != 0 {
		file.WriteByte(0)
	}
	header = elf.Header64{
		Ident: [16]byte{0x7f, 'E', 'L', 'F', byte(elf.ELFCLASS64), byte(elf.ELFDATA2LSB), byte(elf.EV_CURRENT)},
		Type:  uint16(elf.ET_REL), Machine: uint16(elf.EM_BPF), Version: uint32(elf.EV_CURRENT),
		Shoff: uint64(file.Len()), Ehsize: uint16(binary.Size(header)), Shentsize: uint16(binary.Size(elf.Section64{})),
		Shnum: uint16(len(sections)), Shstrndx: uint16(len(sections) - 1),
	}
	write(&file, sections)
	var encodedHeader bytes.Buffer
	write(&encodedHeader, header)
	copy(file.Bytes(), encodedHeader.Bytes())
	return file.Bytes()
}

func write(out *bytes.Buffer, value any) {
	if err := binary.Write(out, binary.LittleEndian, value); err != nil {
		log.Fatal(err)
	}
}
