package helpers

import (
	"slices"
	"testing"

	"github.com/cilium/ebpf/asm"
)

func TestSignatures(t *testing.T) {
	tests := []struct {
		id   asm.BuiltinFunc
		want Signature
	}{
		{asm.FnMapLookupElem, Signature{Arguments: []Argument{Map, Key}, MapResult: true, PacketIO: true}},
		{asm.FnMapUpdateElem, Signature{Arguments: []Argument{Map, Key, Value, Scalar}, PacketIO: true}},
		{asm.FnMapDeleteElem, Signature{Arguments: []Argument{Map, Key}, PacketIO: true}},
		{asm.FnKtimeGetNs, Signature{}},
		{asm.FnTracePrintk, Signature{Arguments: []Argument{Format, Scalar}, GPLOnly: true}},
		{asm.FnGetCurrentPidTgid, Signature{}},
		{asm.FnGetCurrentTask, Signature{GPLOnly: true}},
		{asm.FnGetCurrentTaskBtf, Signature{GPLOnly: true, Return: TrustedTask}},
		{asm.FnGetNsCurrentPidTgid, Signature{Arguments: []Argument{Scalar, Scalar, WriteBuffer, Length}}},
		{asm.FnProbeRead, Signature{Arguments: []Argument{WriteBuffer, Length, AnyValue}, GPLOnly: true}},
		{asm.FnProbeReadStr, Signature{Arguments: []Argument{WriteBuffer, Length, AnyValue}, GPLOnly: true}},
		{asm.FnRingbufReserve, Signature{Arguments: []Argument{Map, Length, Scalar}, Return: RingMemory}},
		{asm.FnRingbufSubmit, Signature{Arguments: []Argument{Reservation, Scalar}, Return: Void}},
		{asm.FnRingbufDiscard, Signature{Arguments: []Argument{Reservation, Scalar}, Return: Void}},
		{asm.FnRingbufOutput, Signature{Arguments: []Argument{Map, ReadBuffer, Length, Scalar}}},
		{asm.FnPerfEventOutput, Signature{Arguments: []Argument{Context, Map, Scalar, ReadBuffer, Length}, GPLOnly: true}},
		{asm.FnProbeReadKernel, Signature{Arguments: []Argument{WriteBuffer, Length, AnyValue}, GPLOnly: true}},
		{asm.FnProbeReadUser, Signature{Arguments: []Argument{WriteBuffer, Length, AnyValue}, GPLOnly: true}},
		{asm.FnProbeReadKernelStr, Signature{Arguments: []Argument{WriteBuffer, Length, AnyValue}, GPLOnly: true}},
		{asm.FnProbeReadUserStr, Signature{Arguments: []Argument{WriteBuffer, Length, AnyValue}, GPLOnly: true}},
		{asm.FnGetCurrentComm, Signature{Arguments: []Argument{WriteBuffer, Length}}},
		{asm.FnGetSmpProcessorId, Signature{Return: Unsigned32}},
		{asm.FnGetPrandomU32, Signature{}},
		{asm.FnTailCall, Signature{Arguments: []Argument{Context, Map, Scalar}, Return: Void}},
		{asm.FnMapPushElem, Signature{Arguments: []Argument{Map, Value, Scalar}, PacketIO: true}},
		{asm.FnMapPopElem, Signature{Arguments: []Argument{Map, WriteValue}}},
		{asm.FnMapPeekElem, Signature{Arguments: []Argument{Map, WriteValue}}},
		{asm.FnRedirect, Signature{Arguments: []Argument{Scalar, Scalar}}},
		{asm.FnRedirectMap, Signature{Arguments: []Argument{Map, Scalar, Scalar}}},
		{asm.FnSkbLoadBytes, Signature{Arguments: []Argument{Context, Scalar, WriteBuffer, Length}}},
	}
	for _, tt := range tests {
		t.Run(tt.id.String(), func(t *testing.T) {
			got, ok := Lookup(tt.id)
			if !ok || !slices.Equal(got.Arguments, tt.want.Arguments) || got.MapResult != tt.want.MapResult ||
				got.GPLOnly != tt.want.GPLOnly || got.Return != tt.want.Return || got.PacketIO != tt.want.PacketIO {
				t.Fatalf("Lookup returned %+v, %v; want %+v", got, ok, tt.want)
			}
		})
	}
	if _, ok := Lookup(asm.BuiltinFunc(1 << 16)); ok {
		t.Fatal("unknown helper has a modeled signature")
	}
}
