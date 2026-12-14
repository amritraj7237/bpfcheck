package progtypes

import (
	"testing"

	"github.com/amritraj7237/bpfcheck/state"
	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
)

func TestContextReads(t *testing.T) {
	tests := []struct {
		name   string
		kind   ebpf.ProgramType
		offset int64
		size   int
		want   state.Kind
	}{
		{"xdp data", ebpf.XDP, 0, 4, state.Packet},
		{"xdp end", ebpf.XDP, 4, 4, state.PacketEnd},
		{"xdp interface index", ebpf.XDP, 12, 4, state.Scalar},
		{"xdp wrong width", ebpf.XDP, 4, 2, state.NotInit},
		{"xdp misalignment", ebpf.XDP, 2, 4, state.NotInit},
		{"xdp outside context", ebpf.XDP, 24, 4, state.NotInit},
		{"socket length", ebpf.SocketFilter, 0, 4, state.Scalar},
		{"socket negative offset", ebpf.SocketFilter, -4, 4, state.NotInit},
		{"socket misalignment", ebpf.SocketFilter, 2, 4, state.NotInit},
		{"socket tc index", ebpf.SocketFilter, 44, 4, state.Scalar},
		{"socket outside context", ebpf.SocketFilter, 192, 4, state.NotInit},
		{"kprobe last register", ebpf.Kprobe, 160, 8, state.Scalar},
		{"kprobe outside context", ebpf.Kprobe, 168, 8, state.NotInit},
		{"kprobe misalignment", ebpf.Kprobe, 4, 8, state.NotInit},
		{"tracepoint field", ebpf.TracePoint, 8, 8, state.Scalar},
		{"tracepoint initial word", ebpf.TracePoint, 0, 8, state.NotInit},
		{"tracepoint outside context", ebpf.TracePoint, 256, 8, state.NotInit},
		{"tracepoint misalignment", ebpf.TracePoint, 10, 4, state.NotInit},
		{"tc packet data", ebpf.SchedCLS, 76, 4, state.Packet},
		{"tc packet end", ebpf.SchedCLS, 80, 4, state.PacketEnd},
		{"tc restricted family", ebpf.SchedCLS, 88, 4, state.NotInit},
		{"cgroup family", ebpf.CGroupSKB, 88, 4, state.Scalar},
		{"cgroup class ID", ebpf.CGroupSKB, 72, 4, state.NotInit},
		{"raw tracepoint last slot", ebpf.RawTracepoint, 88, 8, state.Scalar},
		{"raw tracepoint misalignment", ebpf.RawTracepoint, 4, 8, state.NotInit},
		{"raw tracepoint outside context", ebpf.RawTracepoint, 96, 8, state.NotInit},
		{"unknown type", ebpf.UnspecifiedProgram, 0, 4, state.NotInit},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			reg, ok := ContextRead(tt.kind, tt.offset, tt.size)
			if ok != (tt.want != state.NotInit) || reg.Kind != tt.want {
				t.Fatalf("ContextRead = %v, %v; want kind %d", reg, ok, tt.want)
			}
		})
	}
}

func TestKernelAndHelpers(t *testing.T) {
	for _, version := range []string{"5.15", "6.1", "6.8"} {
		t.Run(version, func(t *testing.T) {
			profile, err := Kernel(version)
			if err != nil || profile.Version != version || profile.ISA4 != (version == "6.8") {
				t.Fatalf("unexpected profile: %+v, error %v", profile, err)
			}
			for _, kind := range []ebpf.ProgramType{ebpf.SocketFilter, ebpf.XDP, ebpf.TracePoint, ebpf.Kprobe, ebpf.SchedCLS, ebpf.CGroupSKB, ebpf.RawTracepoint} {
				if !Supported(kind) || !HelperAvailable(kind, asm.FnKtimeGetNs) ||
					HelperAvailable(kind, asm.FnGetCurrentPidTgid) != (kind != ebpf.SocketFilter) {
					t.Errorf("unexpected common helper availability for %s on %s", kind, version)
				}
			}
		})
	}
	if profile, err := Kernel(""); err != nil || profile.Version != "6.8" {
		t.Fatalf("unexpected default profile: %+v, error %v", profile, err)
	}
	if _, err := Kernel("unknown"); err == nil || Supported(ebpf.UnspecifiedProgram) {
		t.Fatal("expected unrecognized kernel and program types to be rejected")
	}
}
