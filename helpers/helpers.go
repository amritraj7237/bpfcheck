// Package helpers defines the supported BPF helper signatures.
package helpers

import "github.com/cilium/ebpf/asm"

type Argument uint8

const (
	Map Argument = iota + 1
	Key
	Value
	Scalar
	Format
)

type Signature struct {
	Arguments []Argument
	MapResult bool
	GPLOnly   bool
}

var signatures = map[asm.BuiltinFunc]Signature{
	asm.FnMapLookupElem:     {Arguments: []Argument{Map, Key}, MapResult: true},
	asm.FnMapUpdateElem:     {Arguments: []Argument{Map, Key, Value, Scalar}},
	asm.FnMapDeleteElem:     {Arguments: []Argument{Map, Key}},
	asm.FnKtimeGetNs:        {},
	asm.FnTracePrintk:       {Arguments: []Argument{Format, Scalar}, GPLOnly: true},
	asm.FnGetCurrentPidTgid: {},
}

func Lookup(helper asm.BuiltinFunc) (Signature, bool) {
	signature, ok := signatures[helper]
	return signature, ok
}
