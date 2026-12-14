package main

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestEntryPointHelp(t *testing.T) {
	const subprocess = "BPFCHECK_TEST_ENTRY_POINT"
	if os.Getenv(subprocess) == "1" {
		os.Args = []string{"bpfcheck", "-help"}
		main()
		return
	}
	command := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestEntryPointHelp$")
	command.Env = append(os.Environ(), subprocess+"=1")
	out, err := command.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "Usage: bpfcheck") {
		t.Fatalf("help failed: %v\n%s", err, out)
	}
}
