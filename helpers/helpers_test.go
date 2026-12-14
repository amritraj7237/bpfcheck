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
		{asm.FnMapLookupElem, Signature{Arguments: []Argument{Map, Key}, MapResult: true}},
		{asm.FnMapUpdateElem, Signature{Arguments: []Argument{Map, Key, Value, Scalar}}},
		{asm.FnMapDeleteElem, Signature{Arguments: []Argument{Map, Key}}},
		{asm.FnKtimeGetNs, Signature{}},
		{asm.FnTracePrintk, Signature{Arguments: []Argument{Format, Scalar}, GPLOnly: true}},
		{asm.FnGetCurrentPidTgid, Signature{}},
	}
	for _, tt := range tests {
		t.Run(tt.id.String(), func(t *testing.T) {
			got, ok := Lookup(tt.id)
			if !ok || !slices.Equal(got.Arguments, tt.want.Arguments) || got.MapResult != tt.want.MapResult || got.GPLOnly != tt.want.GPLOnly {
				t.Fatalf("Lookup returned %+v, %v; want %+v", got, ok, tt.want)
			}
		})
	}
	if _, ok := Lookup(asm.BuiltinFunc(1 << 16)); ok {
		t.Fatal("unknown helper has a modeled signature")
	}
}
