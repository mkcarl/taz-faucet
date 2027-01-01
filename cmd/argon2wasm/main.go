//go:build js && wasm

package main

import (
	"syscall/js"

	"golang.org/x/crypto/argon2"
)

const (
	challengeLen    = 32
	nonceLen        = 8
	canonicalLen    = challengeLen + nonceLen
	argon2Time      = 1
	argon2MemoryKiB = 16384
	argon2Threads   = 1
	argon2KeyLen    = 32
)

func tazArgon2idHash(_ js.Value, args []js.Value) any {
	if len(args) != 2 {
		panic("__tazArgon2idHash expects 2 arguments: (challengeBytes, nonceBytes)")
	}
	challengeVal := args[0]
	nonceVal := args[1]

	if challengeVal.Get("byteLength").Int() != challengeLen {
		panic("__tazArgon2idHash challengeBytes must be Uint8Array(32)")
	}
	if nonceVal.Get("byteLength").Int() != nonceLen {
		panic("__tazArgon2idHash nonceBytes must be Uint8Array(8)")
	}

	var input [canonicalLen]byte
	if n := js.CopyBytesToGo(input[:challengeLen], challengeVal); n != challengeLen {
		panic("__tazArgon2idHash failed to copy 32 challenge bytes")
	}
	if n := js.CopyBytesToGo(input[challengeLen:canonicalLen], nonceVal); n != nonceLen {
		panic("__tazArgon2idHash failed to copy 8 nonce bytes")
	}

	digest := argon2.IDKey(input[:], input[:16], argon2Time, argon2MemoryKiB, argon2Threads, argon2KeyLen)

	out := js.Global().Get("Uint8Array").New(argon2KeyLen)
	js.CopyBytesToJS(out, digest)
	return out
}

func main() {
	global := js.Global()
	global.Set("__tazArgon2idHash", js.FuncOf(tazArgon2idHash))
	global.Set("__tazArgon2idReady", js.ValueOf(true))
	select {}
}
