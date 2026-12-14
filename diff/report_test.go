package diff

import (
	"testing"

	"github.com/amritraj7237/bpfcheck/verifier"
)

func TestReportCounts(t *testing.T) {
	var report Report
	for _, pair := range [][2]string{
		{verifier.Accept, verifier.Accept},
		{verifier.Reject, verifier.Reject},
		{verifier.Accept, verifier.Reject},
		{verifier.Reject, verifier.Accept},
		{verifier.Unsupported, verifier.Accept},
		{verifier.Accept, "UNAVAILABLE"},
		{verifier.Unsupported, "UNAVAILABLE"},
	} {
		report.Add(Observation{Source: "fixture", Checker: verifier.Result{Verdict: pair[0]}, KernelVerdict: pair[1]})
	}
	want := Summary{Total: 7, Compared: 4, Matched: 2, FalseAccepts: 1, FalseRejects: 1, Unsupported: 2, Unavailable: 2, Agreement: 50}
	if got := report.Sources["fixture"]; got != want || len(report.Observations) != want.Total {
		t.Fatalf("summary = %+v, want %+v", got, want)
	}
}
