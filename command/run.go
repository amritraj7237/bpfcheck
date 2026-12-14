// Package command provides the bpfcheck command-line interface.
package command

import (
	"bytes"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/amritraj7237/bpfcheck/cfg"
	"github.com/amritraj7237/bpfcheck/explain"
	"github.com/amritraj7237/bpfcheck/loader"
	"github.com/amritraj7237/bpfcheck/progtypes"
	"github.com/amritraj7237/bpfcheck/verifier"
	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
)

func Run(args []string, out, errOut io.Writer) int {
	flags := flag.NewFlagSet("bpfcheck", flag.ContinueOnError)
	flags.SetOutput(errOut)
	selected := flags.String("prog", "", "check only this ELF program")
	jsonOutput := flags.Bool("json", false, "write verdicts as JSON")
	sarif := flags.Bool("sarif", false, "write SARIF 2.1.0 findings")
	verbose := flags.Bool("explain", false, "show instructions and register changes on the verdict path")
	disasm := flags.Bool("disasm", false, "print instruction slots, raw bytes and disassembly")
	graph := flags.Bool("cfg", false, "print basic blocks and their outgoing edges")
	kernel := flags.String("kernel", "6.8", "kernel profile (5.15, 6.1, 6.8)")
	btfPath := flags.String("btf", "", "target kernel BTF for CO-RE relocation and kfunc prototypes")
	privileged := flags.Bool("privileged", false, "model privileged direct stack reads for the chosen kernel profile")
	unprivileged := flags.Bool("unprivileged", false, "apply stricter pointer exposure checks on helper arguments")
	flags.Usage = func() {
		fmt.Fprintln(errOut, "Usage: bpfcheck [options] <program.o>")
		flags.PrintDefaults()
	}
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		args = append(append([]string{}, args[1:]...), "--", args[0])
	}
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	formats := 0
	for _, option := range []bool{*jsonOutput, *sarif, *disasm, *graph} {
		if option {
			formats++
		}
	}
	if flags.NArg() != 1 || formats > 1 || (*verbose && (*disasm || *graph)) {
		flags.Usage()
		return 2
	}
	if *privileged && *unprivileged {
		return reportError(errOut, errors.New("-privileged and -unprivileged are mutually exclusive"))
	}
	profile, err := progtypes.Kernel(*kernel)
	if err != nil {
		return reportError(errOut, err)
	}
	object := flags.Arg(0)
	collection, err := loader.Load(object)
	if err != nil {
		return reportError(errOut, fmt.Errorf("%s: %w", object, err))
	}
	names := loader.Names(collection, *selected)
	if len(names) == 0 {
		if *selected != "" {
			return reportError(errOut, fmt.Errorf("%s: program %q was not found", object, *selected))
		}
		return reportError(errOut, fmt.Errorf("%s: no eBPF programs found", object))
	}
	var target *btf.Spec
	if *btfPath != "" {
		target, err = btf.LoadSpec(*btfPath)
		if err != nil {
			return reportError(errOut, fmt.Errorf("target BTF: %w", err))
		}
	} else {
		for _, name := range names {
			program := collection.Programs[name]
			if program.Type == ebpf.Tracing || program.Type == ebpf.LSM ||
				slices.ContainsFunc(program.Instructions, func(inst asm.Instruction) bool { return inst.IsKfuncCall() }) {
				target, _ = btf.LoadSpec("/sys/kernel/btf/vmlinux")
				break
			}
		}
	}
	results := make([]verifier.Result, 0, len(names))
	code := 0
	for _, name := range names {
		program := collection.Programs[name]
		switch {
		case *disasm:
			if err := printDisasm(out, name, program, collection.ByteOrder); err != nil {
				return reportError(errOut, err)
			}
			continue
		case *graph:
			if err := printGraph(out, name, program); err != nil {
				return reportError(errOut, err)
			}
			continue
		}
		relocated, err := loader.Relocate(collection, program, target)
		result := verifier.Result{Program: name, Section: program.SectionName, Profile: profile.Version}
		if err != nil {
			result.Verdict, result.Reason = verifier.Unsupported, err.Error()
		} else {
			result = verifier.Check(name, relocated, collection.Maps, verifier.Options{
				Profile: profile, Privileged: *privileged, Unprivileged: *unprivileged, Trace: *verbose || *sarif,
				TargetBTF: target, ObjectBTF: collection.Types,
			})
		}
		if result.Verdict != verifier.Accept {
			code = 1
		}
		results = append(results, result)
		if !*jsonOutput && !*sarif {
			if err := explain.Text(out, result, *verbose); err != nil {
				return reportError(errOut, err)
			}
		}
	}
	switch {
	case *jsonOutput:
		err = explain.JSON(out, results)
	case *sarif:
		err = explain.SARIF(out, object, results)
	}
	if err != nil {
		return reportError(errOut, err)
	}
	return code
}

func reportError(w io.Writer, err error) int {
	fmt.Fprintln(w, err)
	return 2
}

func printDisasm(w io.Writer, name string, program *ebpf.ProgramSpec, order binary.ByteOrder) error {
	if order == nil {
		order = binary.LittleEndian
	}
	if _, err := fmt.Fprintf(w, "%s (%s):\n", name, program.SectionName); err != nil {
		return err
	}
	pc := uint64(0)
	for _, inst := range program.Instructions {
		var raw bytes.Buffer
		size, err := inst.Marshal(&raw, order)
		if err != nil {
			return fmt.Errorf("instruction %d: %w", pc, err)
		}
		if _, err := fmt.Fprintf(w, "%d: % x\t%v\n", pc, raw.Bytes(), inst); err != nil {
			return err
		}
		pc += size / cfg.SlotSize
	}
	return nil
}

func printGraph(w io.Writer, name string, program *ebpf.ProgramSpec) error {
	graph, issue := cfg.Build(program.Instructions)
	if issue != nil {
		return fmt.Errorf("%s instruction %d: %s", name, issue.PC, issue.Reason)
	}
	for _, block := range graph.Blocks {
		first, last := graph.Nodes[block.First], graph.Nodes[block.Last]
		var successors []int
		for _, index := range [2]int{last.Next, last.Target} {
			if index >= 0 {
				successors = append(successors, graph.Nodes[index].PC)
			}
		}
		if _, err := fmt.Fprintf(w, "%s [%d..%d] -> %v\n", name, first.PC, last.PC, successors); err != nil {
			return err
		}
	}
	return nil
}
