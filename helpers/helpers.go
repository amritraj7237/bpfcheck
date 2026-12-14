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
	Context
	Length
	ReadBuffer
	WriteBuffer
	WriteValue
	Reservation
	AnyValue
)

type Return uint8

const (
	Integer Return = iota
	Unsigned32
	RingMemory
	Void
)

type Signature struct {
	Arguments []Argument
	MapResult bool
	GPLOnly   bool
	Return    Return
}

var signatures = map[asm.BuiltinFunc]Signature{
	asm.FnMapLookupElem:      {Arguments: []Argument{Map, Key}, MapResult: true},
	asm.FnMapUpdateElem:      {Arguments: []Argument{Map, Key, Value, Scalar}},
	asm.FnMapDeleteElem:      {Arguments: []Argument{Map, Key}},
	asm.FnKtimeGetNs:         {},
	asm.FnTracePrintk:        {Arguments: []Argument{Format, Scalar}, GPLOnly: true},
	asm.FnGetCurrentPidTgid:  {},
	asm.FnRingbufReserve:     {Arguments: []Argument{Map, Length, Scalar}, Return: RingMemory},
	asm.FnRingbufSubmit:      {Arguments: []Argument{Reservation, Scalar}, Return: Void},
	asm.FnRingbufDiscard:     {Arguments: []Argument{Reservation, Scalar}, Return: Void},
	asm.FnRingbufOutput:      {Arguments: []Argument{Map, ReadBuffer, Length, Scalar}},
	asm.FnPerfEventOutput:    {Arguments: []Argument{Context, Map, Scalar, ReadBuffer, Length}, GPLOnly: true},
	asm.FnProbeReadKernel:    {Arguments: []Argument{WriteBuffer, Length, AnyValue}, GPLOnly: true},
	asm.FnProbeReadUser:      {Arguments: []Argument{WriteBuffer, Length, AnyValue}, GPLOnly: true},
	asm.FnProbeReadKernelStr: {Arguments: []Argument{WriteBuffer, Length, AnyValue}, GPLOnly: true},
	asm.FnProbeReadUserStr:   {Arguments: []Argument{WriteBuffer, Length, AnyValue}, GPLOnly: true},
	asm.FnGetCurrentComm:     {Arguments: []Argument{WriteBuffer, Length}},
	asm.FnGetSmpProcessorId:  {Return: Unsigned32},
	asm.FnGetPrandomU32:      {},
	asm.FnTailCall:           {Arguments: []Argument{Context, Map, Scalar}, Return: Void},
	asm.FnMapPushElem:        {Arguments: []Argument{Map, Value, Scalar}},
	asm.FnMapPopElem:         {Arguments: []Argument{Map, WriteValue}},
	asm.FnMapPeekElem:        {Arguments: []Argument{Map, WriteValue}},
	asm.FnRedirect:           {Arguments: []Argument{Scalar, Scalar}},
	asm.FnRedirectMap:        {Arguments: []Argument{Map, Scalar, Scalar}},
	asm.FnSkbLoadBytes:       {Arguments: []Argument{Context, Scalar, WriteBuffer, Length}},
}

func Lookup(helper asm.BuiltinFunc) (Signature, bool) {
	signature, ok := signatures[helper]
	return signature, ok
}
