package diff

import "github.com/amritraj7237/bpfcheck/verifier"

type Observation struct {
	Source        string          `json:"source"`
	Name          string          `json:"name"`
	Checker       verifier.Result `json:"checker"`
	KernelVerdict string          `json:"kernel_verdict"`
	KernelLog     string          `json:"kernel_log,omitempty"`
}

type Summary struct {
	Total        int     `json:"total"`
	Compared     int     `json:"compared"`
	Matched      int     `json:"matched"`
	FalseAccepts int     `json:"false_accepts"`
	FalseRejects int     `json:"false_rejects"`
	Unsupported  int     `json:"checker_unsupported"`
	Unavailable  int     `json:"kernel_unavailable"`
	Agreement    float64 `json:"agreement_percent"`
}

type Report struct {
	Kernel       string             `json:"kernel"`
	Profile      string             `json:"profile"`
	Sources      map[string]Summary `json:"sources"`
	Observations []Observation      `json:"observations"`
}

func (report *Report) Add(observation Observation) {
	if report.Sources == nil {
		report.Sources = make(map[string]Summary)
	}
	report.Observations = append(report.Observations, observation)
	summary := report.Sources[observation.Source]
	summary.Total++
	if observation.KernelVerdict == "UNAVAILABLE" {
		summary.Unavailable++
	}
	if observation.Checker.Verdict == verifier.Unsupported {
		summary.Unsupported++
	}
	if observation.KernelVerdict != "UNAVAILABLE" && observation.Checker.Verdict != verifier.Unsupported {
		summary.Compared++
		switch {
		case observation.KernelVerdict == observation.Checker.Verdict:
			summary.Matched++
		case observation.Checker.Verdict == verifier.Accept:
			summary.FalseAccepts++
		default:
			summary.FalseRejects++
		}
		summary.Agreement = 100 * float64(summary.Matched) / float64(summary.Compared)
	}
	report.Sources[observation.Source] = summary
}
