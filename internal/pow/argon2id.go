package pow

import "golang.org/x/crypto/argon2"

const (
	// Argon2Time is the Argon2id iteration parameter (t=1).
	Argon2Time uint32 = 1
	// Argon2MemoryKiB is the Argon2id memory parameter in KiB (16 MiB).
	Argon2MemoryKiB uint32 = 16384
	// Argon2Threads is the Argon2id parallelism parameter (p=1).
	Argon2Threads uint8 = 1
	// Argon2KeyLen is the Argon2id output key length in bytes (32).
	Argon2KeyLen uint32 = 32
)

// HashArgon2id computes argon2.IDKey(input, input[:16], 1, 16384, 1, 32)
// where input is the canonical 40-byte buffer challenge[0:32] || uint64_be(nonce).
func HashArgon2id(challenge [32]byte, nonce uint64) [32]byte {
	input := CanonicalInput(challenge, nonce)
	key := argon2.IDKey(input[:], input[:16], Argon2Time, Argon2MemoryKiB, Argon2Threads, Argon2KeyLen)
	var out [32]byte
	copy(out[:], key)
	return out
}
