package command

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"
)

func TestRunModes(t *testing.T) {
	object := filepath.Join("..", "testdata", "valid.o")
	tests := []struct {
		name, text string
		args       []string
		code       int
	}{
		{"verdict", "demo: ACCEPT", []string{object}, 0},
		{"json verdict", "\"verdict\": \"ACCEPT\"", []string{"-json", object}, 0},
		{"disassembly", "MovImm", []string{"-disasm", object}, 0},
		{"control flow", "demo [0..1]", []string{"-cfg", object}, 0},
		{"missing program", "was not found", []string{"-prog", "other", object}, 2},
		{"unknown profile", "unavailable", []string{"-kernel", "4.19", object}, 2},
		{"conflicting formats", "Usage:", []string{"-json", "-sarif", object}, 2},
		{"conflicting privileges", "mutually exclusive", []string{"-privileged", "-unprivileged", object}, 2},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var out, diagnostics bytes.Buffer
			code := Run(tt.args, &out, &diagnostics)
			text := out.String() + diagnostics.String()
			if code != tt.code || !strings.Contains(text, tt.text) {
				t.Fatalf("code %d, output %q; want code %d and %q", code, text, tt.code, tt.text)
			}
		})
	}
}
