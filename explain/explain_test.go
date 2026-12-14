package explain

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/amritraj7237/bpfcheck/verifier"
)

func TestRejectionText(t *testing.T) {
	var actual bytes.Buffer
	pc := 3
	for _, rule := range verifier.Rules {
		result := verifier.Result{
			Program: "sample", Verdict: verifier.Reject, Rule: rule.ID,
			PC: &pc, Reason: rule.Name, KernelMessage: rule.Kernel, Path: []int{0, pc},
			Trace: []verifier.TraceStep{{PC: pc, Text: "sample instruction", Effect: "rejected"}},
		}
		if err := Text(&actual, result, true); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile("testdata/rejections.txt")
	if err != nil {
		t.Fatal(err)
	}
	if actual.String() != strings.ReplaceAll(string(want), "\r\n", "\n") {
		t.Fatalf("rejection text differs from the fixture:\n%s", &actual)
	}
}

func TestSARIFLocations(t *testing.T) {
	var output bytes.Buffer
	results := []verifier.Result{
		{Program: "ok", Verdict: verifier.Accept},
		{Program: "error", Verdict: verifier.Reject, Rule: "R005", Reason: "nullable",
			Trace: []verifier.TraceStep{{PC: 1, Text: "load", File: "testdata/input.c", Line: 9}}},
	}
	if err := SARIF(&output, "source.o", results); err != nil {
		t.Fatal(err)
	}
	var document struct {
		Runs []struct {
			Results []struct {
				RuleID    string `json:"ruleId"`
				CodeFlows []json.RawMessage
				Locations []struct {
					PhysicalLocation struct {
						ArtifactLocation struct{ URI string }
						Region           struct{ StartLine int }
					}
				}
			}
		}
	}
	if err := json.Unmarshal(output.Bytes(), &document); err != nil {
		t.Fatal(err)
	}
	if len(document.Runs) != 1 || len(document.Runs[0].Results) != 1 {
		t.Fatalf("expected one rejection in SARIF, got %s", &output)
	}
	result := document.Runs[0].Results[0]
	if result.RuleID != "R005" || len(result.CodeFlows) != 1 || len(result.Locations) != 1 {
		t.Fatalf("unexpected finding: %+v", result)
	}
	location := result.Locations[0].PhysicalLocation
	if location.ArtifactLocation.URI != "testdata/input.c" || location.Region.StartLine != 9 {
		t.Fatalf("unexpected location: %+v", location)
	}
}
