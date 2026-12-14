package diff

import (
	"errors"
	"fmt"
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
	out := Observation{
		Source: c.Source, Name: c.Name,
		Checker: verifier.Check(c.Name, c.Program, c.Maps, options),
	}
	out.KernelVerdict, out.KernelLog = load(c)
	return out
}

func load(c Case) (string, string) {
	program := c.Program.Copy()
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
				return "UNAVAILABLE", "no specification for map " + name
			}
			copy := spec.Copy()
			copy.Pinning = ebpf.PinNone
			var err error
			object, err = ebpf.NewMap(copy)
			if err != nil {
				return "UNAVAILABLE", fmt.Sprintf("create map %s: %v", name, err)
			}
			maps[name] = object
		}
		if err := inst.AssociateMap(object); err != nil {
			return "UNAVAILABLE", err.Error()
		}
	}
	object, err := ebpf.NewProgram(program)
	if err == nil {
		object.Close()
		return verifier.Accept, ""
	}
	var verifierError *ebpf.VerifierError
	if errors.As(err, &verifierError) && len(verifierError.Log) > 0 {
		return verifier.Reject, strings.Join(verifierError.Log, "\n")
	}
	return "UNAVAILABLE", err.Error()
}
