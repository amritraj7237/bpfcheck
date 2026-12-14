package diff

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/amritraj7237/bpfcheck/verifier"
	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

func KernelRelease() (string, error) {
	var info unix.Utsname
	if err := unix.Uname(&info); err != nil {
		return "", err
	}
	return unix.ByteSliceToString(info.Release[:]), nil
}

func Compare(c Case, options verifier.Options) Observation {
	if !options.Unprivileged && os.Geteuid() == 0 {
		options.Privileged = true
	}
	out := Observation{
		Source: c.Source, Name: c.Name,
	}
	if c.CheckerError != nil {
		out.Checker = verifier.Result{Program: c.Name, Section: c.KernelProgram.SectionName, Profile: options.Profile.Version,
			Verdict: verifier.Unsupported, Reason: c.CheckerError.Error()}
	} else {
		out.Checker = verifier.Check(c.Name, c.Program, c.Maps, options)
	}
	out.KernelVerdict, out.KernelLog = load(c, false)
	if out.KernelVerdict == verifier.Accept && out.Checker.Verdict == verifier.Reject {
		if verdict, log := load(c, true); verdict == verifier.Accept {
			out.KernelLog = log
		}
	}
	return out
}

func load(c Case, logSuccess bool) (string, string) {
	input := c.KernelProgram
	if input == nil {
		input = c.Program
	}
	program := input.Copy()
	if c.AttachProgram != nil {
		target, err := ebpf.NewProgram(c.AttachProgram.Copy())
		if err != nil {
			return "UNAVAILABLE", fmt.Sprintf("load the same-object attach target %s: %v", c.AttachProgram.Name, err)
		}
		defer target.Close()
		program.AttachTarget = target
	}
	maps := make(map[string]*ebpf.Map)
	defer func() {
		for _, m := range maps {
			m.Close()
		}
	}()
	for index := range program.Instructions {
		inst := &program.Instructions[index]
		if !inst.IsLoadFromMap() {
			continue
		}
		name := inst.Reference()
		object := maps[name]
		if object == nil {
			spec := c.Maps[name]
			if spec == nil {
				if verdict, log := loadWithCollection(c, input, logSuccess); verdict != "" {
					return verdict, log
				}
				return "UNAVAILABLE", "no specification for map " + name
			}
			copy := spec.Copy()
			copy.Pinning = ebpf.PinNone
			var err error
			object, err = ebpf.NewMap(copy)
			if err != nil {
				if verdict, log := loadWithCollection(c, input, logSuccess); verdict != "" {
					return verdict, log
				}
				return "UNAVAILABLE", fmt.Sprintf("create map %s: %v", name, err)
			}
			maps[name] = object
		}
		if err := inst.AssociateMap(object); err != nil {
			return "UNAVAILABLE", err.Error()
		}
	}
	var options ebpf.ProgramOptions
	if logSuccess {
		options.LogLevel = ebpf.LogLevelBranch
	}
	object, err := ebpf.NewProgramWithOptions(program, options)
	if err == nil {
		defer object.Close()
		return verifier.Accept, object.VerifierLog
	}
	var verifierError *ebpf.VerifierError
	if errors.As(err, &verifierError) && len(verifierError.Log) > 0 {
		return verifier.Reject, strings.Join(verifierError.Log, "\n")
	}
	return "UNAVAILABLE", err.Error()
}

// The collection loader resolves virtual kconfig maps and symbolic initial
// entries in program arrays. An error while loading a dependency cannot be
// attributed to the subject as a verifier rejection.
func loadWithCollection(c Case, input *ebpf.ProgramSpec, logSuccess bool) (string, string) {
	if c.Collection == nil || c.AttachProgram != nil {
		return "", ""
	}
	if input.ByteOrder == binary.BigEndian {
		return "UNAVAILABLE", "can't load BigEndian program on LittleEndian"
	}
	spec := c.Collection.Copy()
	const subject = "__bpfcheck_subject"
	spec.Programs[subject] = input.Copy()
	for _, item := range spec.Maps {
		item.Pinning = ebpf.PinNone
	}
	var options ebpf.CollectionOptions
	if logSuccess {
		options.Programs.LogLevel = ebpf.LogLevelBranch
	}
	var result struct {
		Program *ebpf.Program `ebpf:"__bpfcheck_subject"`
	}
	if err := spec.LoadAndAssign(&result, &options); err != nil {
		if !strings.Contains(err.Error(), "program array") {
			return "UNAVAILABLE", "resolve ELF dependencies: " + err.Error()
		}
		collection, err := ebpf.NewCollectionWithOptions(spec, options)
		if err != nil {
			return "UNAVAILABLE", "resolve initialized program array: " + err.Error()
		}
		defer collection.Close()
		return verifier.Accept, collection.Programs[subject].VerifierLog
	}
	defer result.Program.Close()
	return verifier.Accept, result.Program.VerifierLog
}
