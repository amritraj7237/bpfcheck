// Package fixtures compiles the checked-in BPF examples.
package fixtures

import (
	"context"
	"fmt"
	"os"
	"os/exec"
)

func Clang() (string, error) {
	name := os.Getenv("BPFCHECK_CLANG")
	if name == "" {
		name = "clang"
	}
	return exec.LookPath(name)
}

func Compile(ctx context.Context, clang, source, output string) error {
	command := exec.CommandContext(ctx, clang, "-O2", "-g", "-target", "bpf", "-c", source, "-o", output)
	data, err := command.CombinedOutput()
	if err != nil {
		return fmt.Errorf("compile %s: %w\n%s", source, err, data)
	}
	return nil
}
