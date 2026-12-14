// Package progtypes describes modeled program contexts and kernel profiles.
package progtypes

import (
	"fmt"

	"github.com/amritraj7237/bpfcheck/state"
	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
)

type Profile struct {
	Version              string
	ISA4                 bool
	PrivilegedStackReads bool
}

func Kernel(version string) (Profile, error) {
	switch version {
	case "5.15":
		return Profile{Version: version}, nil
	case "6.1":
		return Profile{Version: version, PrivilegedStackReads: true}, nil
	case "", "6.8":
		return Profile{Version: "6.8", ISA4: true, PrivilegedStackReads: true}, nil
	default:
		return Profile{}, fmt.Errorf("kernel profile %q is unavailable (choose 5.15, 6.1 or 6.8)", version)
	}
}

func Supported(kind ebpf.ProgramType) bool {
	switch kind {
	case ebpf.SocketFilter, ebpf.XDP, ebpf.Kprobe, ebpf.TracePoint:
		return true
	default:
		return false
	}
}

func ContextRead(kind ebpf.ProgramType, offset int64, size int) (state.Reg, bool) {
	if offset < 0 || size <= 0 || offset%int64(size) != 0 {
		return state.Reg{}, false
	}
	switch kind {
	case ebpf.XDP:
		if size == 4 {
			switch offset {
			case 0:
				return state.Reg{Kind: state.Packet}, true
			case 4:
				return state.Reg{Kind: state.PacketEnd}, true
			case 12, 16, 20:
				return state.MemoryScalar(size), true
			}
		}
	case ebpf.SocketFilter:
		// len, pkt_type, mark, queue_mapping, protocol, VLAN and ifindex fields.
		if size == 4 && offset <= 40 {
			return state.MemoryScalar(size), true
		}
	case ebpf.Kprobe:
		// The common x86-64 pt_regs layout.
		if offset <= 168-int64(size) {
			return state.MemoryScalar(size), true
		}
	case ebpf.TracePoint:
		// The initial word is reserved by the tracing context.
		if offset >= 8 && offset <= 256-int64(size) {
			return state.MemoryScalar(size), true
		}
	}
	return state.Reg{}, false
}

func HelperAvailable(kind ebpf.ProgramType, helper asm.BuiltinFunc) bool {
	switch helper {
	case asm.FnGetCurrentPidTgid:
		return kind != ebpf.SocketFilter
	case asm.FnProbeReadKernel, asm.FnProbeReadUser, asm.FnProbeReadKernelStr, asm.FnProbeReadUserStr:
		return kind == ebpf.Kprobe || kind == ebpf.TracePoint || kind == ebpf.RawTracepoint
	case asm.FnRedirect:
		return kind == ebpf.XDP || kind == ebpf.SchedCLS
	case asm.FnRedirectMap:
		return kind == ebpf.XDP
	case asm.FnSkbLoadBytes:
		return kind == ebpf.SocketFilter || kind == ebpf.SchedCLS || kind == ebpf.CGroupSKB
	case asm.FnPerfEventOutput:
		return Supported(kind)
	default:
		// The remaining modeled helper IDs predate the oldest supported profile.
		return true
	}
}
