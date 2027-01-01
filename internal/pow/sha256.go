package pow

import "crypto/sha256"

// HashSHA256 computes sha256(challenge[0:32] || uint64_be(nonce)).
func HashSHA256(challenge [32]byte, nonce uint64) [32]byte {
	input := CanonicalInput(challenge, nonce)
	return sha256.Sum256(input[:])
}
