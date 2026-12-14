// Package explain renders verifier diagnostics for people and CI systems.
package explain

import (
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/amritraj7237/bpfcheck/verifier"
)

func Text(w io.Writer, result verifier.Result, verbose bool) error {
	var out strings.Builder
	fmt.Fprintf(&out, "%s: %s", result.Program, result.Verdict)
	if result.Rule != "" {
		fmt.Fprintf(&out, " (%s)", result.Rule)
	}
	if result.PC != nil {
		fmt.Fprintf(&out, " at instruction %d", *result.PC)
	}
	fmt.Fprintf(&out, " — %s\n", result.Reason)
	if verbose {
		for _, step := range result.Trace {
			fmt.Fprintf(&out, "  insn %d: %s", step.PC, step.Text)
			if step.Effect != "" {
				fmt.Fprintf(&out, "  %s", step.Effect)
			}
			fmt.Fprintln(&out)
		}
		if result.KernelMessage != "" {
			fmt.Fprintf(&out, "  kernel-style message: %s\n", result.KernelMessage)
		}
		if len(result.Path) > 0 {
			parts := make([]string, len(result.Path))
			for index, pc := range result.Path {
				parts[index] = strconv.Itoa(pc)
			}
			fmt.Fprintf(&out, "  path: %s\n", strings.Join(parts, " -> "))
		}
	}
	_, err := io.WriteString(w, out.String())
	return err
}

func JSON(w io.Writer, value any) error {
	encoder := json.NewEncoder(w)
	encoder.SetIndent("", "  ")
	return encoder.Encode(value)
}

func SARIF(w io.Writer, object string, results []verifier.Result) error {
	rules := make([]map[string]any, 0, len(verifier.Rules))
	for _, rule := range verifier.Rules {
		rules = append(rules, map[string]any{
			"id": rule.ID, "shortDescription": map[string]string{"text": rule.Name},
		})
	}
	findings := make([]map[string]any, 0)
	for _, result := range results {
		if result.Verdict != verifier.Reject {
			continue
		}
		finding := map[string]any{
			"ruleId": result.Rule, "level": "error",
			"message":   map[string]string{"text": result.Program + ": " + result.Reason},
			"locations": []any{location(object, result.Trace)},
		}
		var thread []map[string]any
		for _, step := range result.Trace {
			site := location(object, []verifier.TraceStep{step})
			site["message"] = map[string]string{"text": fmt.Sprintf("Instruction %d: %s", step.PC, step.Text)}
			thread = append(thread, map[string]any{"location": site})
		}
		if len(thread) > 0 {
			finding["codeFlows"] = []any{map[string]any{
				"threadFlows": []any{map[string]any{"locations": thread}},
			}}
		}
		findings = append(findings, finding)
	}
	return JSON(w, map[string]any{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
		"runs": []any{map[string]any{
			"tool":    map[string]any{"driver": map[string]any{"name": "bpfcheck", "rules": rules}},
			"results": findings,
		}},
	})
}

func location(object string, trace []verifier.TraceStep) map[string]any {
	path := artifactPath(object)
	var line uint32
	if len(trace) > 0 {
		last := trace[len(trace)-1]
		if last.File != "" {
			if source := artifactPath(last.File); source != "" {
				path, line = source, last.Line
			}
		}
	}
	if path == "" {
		path = filepath.Base(object)
	}
	uri := (&url.URL{Path: filepath.ToSlash(path)}).String()
	place := map[string]any{"artifactLocation": map[string]string{"uri": uri}}
	if line != 0 {
		place["region"] = map[string]uint32{"startLine": line}
	}
	return map[string]any{"physicalLocation": place}
}

func artifactPath(path string) string {
	path = filepath.Clean(path)
	if filepath.IsAbs(path) {
		cwd, err := os.Getwd()
		if err != nil {
			return ""
		}
		path, err = filepath.Rel(cwd, path)
		if err != nil {
			return ""
		}
	}
	if path == ".." || strings.HasPrefix(path, ".."+string(filepath.Separator)) {
		return ""
	}
	return path
}
