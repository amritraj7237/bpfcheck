package diff

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/amritraj7237/bpfcheck/loader"
	"github.com/amritraj7237/bpfcheck/progtypes"
	"github.com/amritraj7237/bpfcheck/verifier"
	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/rlimit"
)

func TestKernelAgreement(t *testing.T) {
	if os.Geteuid() != 0 || os.Getenv("BPFCHECK_REAL_KERNEL") != "1" {
		t.Skip("set BPFCHECK_REAL_KERNEL=1 and run as root on a dedicated Linux test host")
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatal(err)
	}
	release, err := KernelRelease()
	if err != nil {
		t.Fatal(err)
	}
	profile, err := progtypes.Kernel(os.Getenv("BPFCHECK_KERNEL_PROFILE"))
	if err != nil {
		t.Fatal(err)
	}
	if os.Getenv("BPFCHECK_REQUIRE_PROFILE") == "1" && !strings.HasPrefix(release, profile.Version+".") {
		t.Fatalf("requested kernel %s but the guest is running %s", profile.Version, release)
	}
	report := Report{Kernel: release, Profile: profile.Version}
	target, err := btf.LoadSpec("/sys/kernel/btf/vmlinux")
	if err != nil {
		t.Logf("target BTF: %v", err)
	}
	options := verifier.Options{Profile: profile, TargetBTF: target}
	for _, fixture := range SyntheticCorpus() {
		report.Add(Compare(fixture, options))
	}
	for _, corpus := range []struct{ label, variable string }{
		{"golden", "BPFCHECK_GOLDEN_OBJECTS"},
		{"cilium/ebpf", "BPFCHECK_CILIUM_OBJECTS"},
		{"libbpf-bootstrap", "BPFCHECK_LIBBPF_OBJECTS"},
	} {
		path := os.Getenv(corpus.variable)
		if path == "" {
			continue
		}
		for _, name := range strings.Split(path, string(os.PathListSeparator)) {
			addObject(t, &report, options, corpus.label, name, "")
		}
	}
	for _, source := range []string{"synthetic", "golden", "cilium/ebpf", "libbpf-bootstrap"} {
		summary, exists := report.Sources[source]
		if !exists {
			continue
		}
		t.Logf("%s on %s (profile %s): %d/%d matched, %d total, %.2f%% agreement, %d false accepts, %d false rejects, %d unsupported, %d unavailable",
			source, release, profile.Version, summary.Matched, summary.Compared, summary.Total, summary.Agreement,
			summary.FalseAccepts, summary.FalseRejects, summary.Unsupported, summary.Unavailable)
	}
	for _, row := range report.Observations {
		if row.KernelVerdict == "UNAVAILABLE" || (row.Checker.Verdict != verifier.Unsupported && row.Checker.Verdict != row.KernelVerdict) {
			t.Logf("%s/%s: checker=%s %s (%s), kernel=%s: %s", row.Source, row.Name, row.Checker.Verdict, row.Checker.Rule, row.Checker.Reason, row.KernelVerdict, lastLines(row.KernelLog, 5))
		}
		if profile.Version == "6.8" && strings.HasPrefix(row.Name, "kfunc_calls.o:") &&
			(row.Checker.Verdict == verifier.Unsupported || row.KernelVerdict == "UNAVAILABLE" || row.Checker.Verdict != row.KernelVerdict) {
			t.Errorf("kfunc fixture %s needs matching checker and Linux verdicts: checker=%s (%s), kernel=%s (%s)",
				row.Name, row.Checker.Verdict, row.Checker.Reason, row.KernelVerdict, lastLines(row.KernelLog, 5))
		}
	}
	if path := os.Getenv("BPFCHECK_DIFF_REPORT"); path != "" {
		data, err := json.MarshalIndent(report, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, append(data, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for source, summary := range report.Sources {
		if summary.FalseAccepts != 0 {
			t.Errorf("%s on %s has %d false accepts", source, release, summary.FalseAccepts)
		}
	}
	synthetic := report.Sources["synthetic"]
	if synthetic.Compared < 100 || synthetic.Agreement < 95 {
		t.Errorf("the synthetic corpus requires at least 100 comparisons and 95%% agreement; got %d at %.2f%%", synthetic.Compared, synthetic.Agreement)
	}
	if golden, exists := report.Sources["golden"]; exists && (golden.Compared < 30 || golden.Agreement < 90) {
		t.Errorf("fixture differential target is at least 30 comparisons and 90%% agreement; got %d at %.2f%%", golden.Compared, golden.Agreement)
	}
}

func addObject(t *testing.T, report *Report, options verifier.Options, source, path, label string) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.IsDir() {
		entries, err := os.ReadDir(path)
		if err != nil {
			t.Fatal(err)
		}
		for _, entry := range entries {
			if entry.IsDir() || strings.HasSuffix(entry.Name(), ".o") || strings.HasSuffix(entry.Name(), ".elf") {
				addObject(t, report, options, source, filepath.Join(path, entry.Name()), filepath.ToSlash(filepath.Join(label, entry.Name())))
			}
		}
		return
	}
	if label == "" {
		label = filepath.Base(path)
	}
	collection, err := loader.Load(path)
	if err != nil {
		report.Add(Observation{Source: source, Name: label,
			Checker:       verifier.Result{Verdict: verifier.Unsupported, Reason: "ELF input: " + err.Error()},
			KernelVerdict: "UNAVAILABLE", KernelLog: err.Error()})
		return
	}
	names := loader.Names(collection, "")
	if len(names) == 0 {
		const reason = "ELF contains no BPF program entry points"
		report.Add(Observation{Source: source, Name: label,
			Checker: verifier.Result{Verdict: verifier.Unsupported, Reason: reason}, KernelVerdict: "UNAVAILABLE", KernelLog: reason})
	}
	for _, name := range names {
		original := collection.Programs[name]
		program, err := loader.Relocate(collection, original, options.TargetBTF)
		options.ObjectBTF = collection.Types
		options.AttachTargetBTF = nil
		var attach *ebpf.ProgramSpec
		if original.Type == ebpf.Tracing && (original.AttachType == ebpf.AttachTraceFEntry || original.AttachType == ebpf.AttachTraceFExit) {
			candidate := collection.Programs[original.AttachTo]
			if candidate != nil && (candidate.Type == ebpf.XDP || candidate.Type == ebpf.SchedCLS) {
				attach = candidate
				options.AttachTargetBTF = collection.Types
			}
		}
		report.Add(Compare(Case{Source: source, Name: label + ":" + name, Program: program,
			KernelProgram: original, CheckerError: err, Maps: collection.Maps, Collection: collection, AttachProgram: attach}, options))
	}
}

func lastLines(text string, count int) string {
	lines := strings.Split(strings.TrimSpace(text), "\n")
	return strings.Join(lines[max(0, len(lines)-count):], " | ")
}
