package fixtures

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestClangOverride(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing-compiler")
	t.Setenv("BPFCHECK_CLANG", path)
	if found, err := Clang(); err == nil || found != "" {
		t.Fatalf("expected an explicit missing compiler error, got %q and %v", found, err)
	}
}

func TestCompileErrorIncludesSource(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing-compiler")
	if err := Compile(t.Context(), path, "example.c", "example.o"); err == nil ||
		!strings.Contains(err.Error(), "compile example.c") {
		t.Fatalf("expected a source-specific compile error, got %v", err)
	}
}
