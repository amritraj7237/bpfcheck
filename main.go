package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"github.com/cilium/ebpf"
)

const maxObjectBytes = 4 << 20

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, out, errOut io.Writer) int {
	flags := flag.NewFlagSet("bpfcheck", flag.ContinueOnError)
	flags.SetOutput(errOut)
	programName := flags.String("prog", "", "check only this program")
	jsonOutput := flags.Bool("json", false, "write results as JSON")
	explain := flags.Bool("explain", false, "show the instruction path for a verdict")
	disassemble := flags.Bool("disasm", false, "print decoded instructions")
	flags.Usage = func() {
		fmt.Fprintln(errOut, "Usage: bpfcheck [options] <program.o>")
		flags.PrintDefaults()
	}
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		args = append(append([]string{}, args[1:]...), "--", args[0])
	}
	if err := flags.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if flags.NArg() != 1 || (*disassemble && (*jsonOutput || *explain)) {
		flags.Usage()
		return 2
	}

	path := flags.Arg(0)
	collection, err := readObject(path)
	if err != nil {
		fmt.Fprintf(errOut, "%s: %v\n", path, err)
		return 2
	}
	var names []string
	for name := range collection.Programs {
		if *programName == "" || name == *programName {
			names = append(names, name)
		}
	}
	if len(names) == 0 {
		if *programName != "" {
			fmt.Fprintf(errOut, "%s: program %q was not found\n", path, *programName)
		} else {
			fmt.Fprintf(errOut, "%s: no eBPF programs found\n", path)
		}
		return 2
	}
	slices.Sort(names)

	results := make([]result, 0, len(names))
	exitCode := 0
	for _, name := range names {
		program := collection.Programs[name]
		if *disassemble {
			fmt.Fprintf(out, "%s (%s)\n%v", name, program.SectionName, program.Instructions)
			continue
		}
		verdict := check(name, program)
		results = append(results, verdict)
		switch verdict.Verdict {
		case rejected:
			exitCode = max(exitCode, 1)
		case unsupported:
			exitCode = 2
		}
		if *jsonOutput {
			continue
		}
		fmt.Fprintf(out, "%s: %s", name, verdict.Verdict)
		if verdict.Rule != "" {
			fmt.Fprintf(out, " (%s)", verdict.Rule)
		}
		if verdict.PC != nil {
			fmt.Fprintf(out, " at instruction %d", *verdict.PC)
		}
		fmt.Fprintf(out, " — %s\n", verdict.Reason)
		if *explain && len(verdict.Path) > 0 {
			fmt.Fprintf(out, "  path: %v\n", verdict.Path)
		}
	}
	if *jsonOutput {
		encoder := json.NewEncoder(out)
		encoder.SetIndent("", "  ")
		if err := encoder.Encode(results); err != nil {
			fmt.Fprintln(errOut, err)
			return 2
		}
	}
	return exitCode
}

func readObject(path string) (*ebpf.CollectionSpec, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > maxObjectBytes {
		return nil, fmt.Errorf("expected a regular ELF object of at most %d MiB", maxObjectBytes>>20)
	}
	return ebpf.LoadCollectionSpecFromReader(io.NewSectionReader(file, 0, maxObjectBytes))
}
