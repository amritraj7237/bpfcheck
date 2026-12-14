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
	case ebpf.SocketFilter, ebpf.XDP, ebpf.Kprobe, ebpf.TracePoint, ebpf.SchedCLS, ebpf.CGroupSKB, ebpf.RawTracepoint,
		ebpf.Tracing, ebpf.LSM, ebpf.PerfEvent, ebpf.SkLookup:
		return true
	default:
		return false
	}
}

type Access uint8

const (
	Invalid Access = iota
	Modeled
	Unmodeled
)

func ContextRead(kind ebpf.ProgramType, offset int64, size int) (state.Reg, bool) {
	profile, _ := Kernel("")
	value, access := profile.ContextAccess(kind, offset, size, false, false)
	return value, access == Modeled
}

func (profile Profile) ContextAccess(kind ebpf.ProgramType, offset int64, size int, write, unprivileged bool) (state.Reg, Access) {
	switch kind {
	case ebpf.PerfEvent, ebpf.SkLookup:
		if write || offset < 0 || (size != 1 && size != 2 && size != 4 && size != 8) || offset%int64(size) != 0 {
			return state.Reg{}, Invalid
		}
		if kind == ebpf.PerfEvent {
			if (offset < 168 && size == 8) || (offset >= 168 && offset <= 184-int64(size)) {
				return state.MemoryScalar(size), Modeled
			}
		} else if offset == 0 && size == 8 {
			return state.Reg{Kind: state.KernelObjectOrNull, BTFName: "sock"}, Modeled
		} else if offset >= 8 && offset < 68 && size <= 4 && (profile.Version != "5.15" || offset < 64) {
			return state.MemoryScalar(size), Modeled
		}
		return state.Reg{}, Invalid
	case ebpf.SocketFilter, ebpf.SchedCLS, ebpf.CGroupSKB, ebpf.RawTracepoint:
		if offset < 0 || (size != 1 && size != 2 && size != 4 && size != 8) || offset%int64(size) != 0 {
			return state.Reg{}, Invalid
		}
		if kind != ebpf.RawTracepoint {
			return skbContext(kind, offset, size, write, unprivileged, profile.Version == "5.15")
		}
		// Raw tracepoint contexts expose up to twelve aligned 64-bit argument slots.
		if !write && offset < 12*8 {
			return state.MemoryScalar(size), Modeled
		}
		return state.Reg{}, Invalid
	}
	if !write {
		if reg, ok := legacyContext(kind, offset, size); ok {
			return reg, Modeled
		}
	}
	return state.Reg{}, Unmodeled
}

func legacyContext(kind ebpf.ProgramType, offset int64, size int) (state.Reg, bool) {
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

func skbContext(kind ebpf.ProgramType, offset int64, size int, write, unprivileged, olderLayout bool) (state.Reg, Access) {
	const (
		mark              = 8
		queueMapping      = 12
		priority          = 32
		tcIndex           = 44
		cb                = 48
		cbEnd             = 68
		tcClassID         = 72
		data              = 76
		dataEnd           = 80
		family            = 88
		remoteIP4         = 92
		localIPv6End      = 132
		localPortEnd      = 140
		dataMeta          = 140
		flowKeys          = 144
		timestamp         = 152
		wireLen           = 160
		socket            = 168
		timestampType     = 180
		hardwareTimestamp = 184
		end               = 192
	)
	if offset > end-int64(size) || (olderLayout && offset >= timestampType) {
		return state.Reg{}, Invalid
	}
	finish := offset + int64(size)
	if offset >= flowKeys && finish <= timestamp {
		return state.Reg{}, Invalid
	}
	field := offset &^ 3
	controlBuffer := offset >= cb && finish <= cbEnd
	if kind == ebpf.SocketFilter {
		if (write && !controlBuffer) || field == tcClassID || field == data || field == dataEnd ||
			field == dataMeta || field == wireLen || (offset >= family && offset < localPortEnd) ||
			(offset >= timestamp && offset < wireLen) || offset >= hardwareTimestamp {
			return state.Reg{}, Invalid
		}
	}
	if kind == ebpf.CGroupSKB && (field == tcClassID || field == dataMeta || field == wireLen) {
		return state.Reg{}, Invalid
	}
	if kind == ebpf.SchedCLS && offset >= family && offset < localPortEnd {
		return state.Reg{}, Invalid
	}
	if write {
		allowed := field == mark || field == priority || controlBuffer
		allowed = allowed || (offset == timestamp && size == 8 && (kind == ebpf.SchedCLS || !unprivileged))
		allowed = allowed || (kind == ebpf.SchedCLS && (field == queueMapping || field == tcIndex || field == tcClassID))
		if !allowed || (offset != timestamp && !controlBuffer && size != 4) {
			return state.Reg{}, Invalid
		}
		return state.Reg{}, Modeled
	}
	switch {
	case field == data || field == dataEnd || field == dataMeta:
		if size != 4 || (kind == ebpf.CGroupSKB && unprivileged) {
			return state.Reg{}, Invalid
		}
		if field == dataMeta {
			return state.Reg{}, Unmodeled
		}
		if field == data {
			return state.Reg{Kind: state.Packet}, Modeled
		}
		return state.Reg{Kind: state.PacketEnd}, Modeled
	case offset >= socket && offset < socket+8:
		if offset == socket && size == 8 {
			return state.Reg{Kind: state.KernelObjectOrNull, BTFName: "sock_common"}, Modeled
		}
		// Keep unknown socket-field access out of the scalar model.
		return state.Reg{}, Unmodeled
	case offset >= cb && finish <= cbEnd,
		offset == timestamp && size == 8,
		offset == hardwareTimestamp && size == 8,
		offset >= remoteIP4 && offset < localIPv6End && size == 4:
		return state.MemoryScalar(size), Modeled
	case offset == timestampType && size == 1 && kind == ebpf.SchedCLS:
		return state.Reg{}, Unmodeled
	case (offset >= timestamp && offset < wireLen) || offset >= timestampType ||
		(offset >= remoteIP4 && offset < localIPv6End) || size > 4:
		return state.Reg{}, Invalid
	default:
		return state.MemoryScalar(size), Modeled
	}
}

// ReturnLimit describes limits checked by the kernel when loading a program.
// Unbound classifier and raw tracepoint programs accept any scalar return.
func ReturnLimit(kind ebpf.ProgramType, attach ebpf.AttachType) (int64, bool) {
	if kind == ebpf.Tracing {
		switch attach {
		case ebpf.AttachTraceFEntry, ebpf.AttachTraceFExit:
			return 0, true
		case ebpf.AttachTraceIter:
			return 1, true
		}
	}
	if kind == ebpf.SkLookup {
		return 1, true
	}
	if kind == ebpf.CGroupSKB {
		if attach == ebpf.AttachCGroupInetEgress {
			return 3, true
		}
		return 1, true
	}
	return 0, false
}

func HelperAvailable(kind ebpf.ProgramType, helper asm.BuiltinFunc) bool {
	switch helper {
	case asm.FnGetCurrentPidTgid:
		return kind != ebpf.SocketFilter
	case asm.FnProbeReadKernel, asm.FnProbeReadUser, asm.FnProbeReadKernelStr, asm.FnProbeReadUserStr,
		asm.FnProbeRead, asm.FnProbeReadStr, asm.FnGetCurrentTask, asm.FnGetCurrentTaskBtf, asm.FnGetNsCurrentPidTgid:
		return kind == ebpf.Kprobe || kind == ebpf.TracePoint || kind == ebpf.RawTracepoint ||
			kind == ebpf.Tracing || kind == ebpf.LSM || kind == ebpf.PerfEvent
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
