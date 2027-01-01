package pow

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/big"
)

const (
	// AlgoSHA256 is the identifier for the pure-JS / Go SHA-256 PoW algorithm.
	AlgoSHA256 = "sha256-v1"
	// AlgoArgon2id is the identifier for the WASM / Go Argon2id PoW algorithm.
	AlgoArgon2id = "argon2id-v1"

	// ChallengeBytes is the raw length of a PoW challenge.
	ChallengeBytes = 32
	// CanonicalInputBytes is the length of challenge[0:32] || uint64_be(nonce).
	CanonicalInputBytes = 40
)

var (
	// ErrInvalidWork is returned when PoW difficulty work is < 2.
	ErrInvalidWork = errors.New("pow work must be >= 2")
	// ErrInvalidAlgorithm is returned for unsupported PoW algorithm identifiers.
	ErrInvalidAlgorithm = errors.New("invalid pow algorithm")
	// ErrInvalidChallenge is returned when a challenge hex string is malformed.
	ErrInvalidChallenge = errors.New("invalid challenge hex")

	twoTo256 = new(big.Int).Lsh(big.NewInt(1), 256)
)

// CanonicalInput constructs the 40-byte PoW input: challenge[0:32] || uint64_be(nonce).
func CanonicalInput(challenge [32]byte, nonce uint64) [40]byte {
	var input [40]byte
	copy(input[:32], challenge[:])
	binary.BigEndian.PutUint64(input[32:40], nonce)
	return input
}

// GenerateChallengeHex returns 32 CSPRNG bytes encoded as 64 lowercase hex chars.
func GenerateChallengeHex() (string, error) {
	var buf [ChallengeBytes]byte
	if _, err := io.ReadFull(rand.Reader, buf[:]); err != nil {
		return "", fmt.Errorf("generate challenge: %w", err)
	}
	return hex.EncodeToString(buf[:]), nil
}

// DecodeChallengeHex validates and decodes a 64-char lowercase hex challenge into 32 bytes.
func DecodeChallengeHex(challengeHex string) ([32]byte, error) {
	var out [32]byte
	if len(challengeHex) != ChallengeBytes*2 {
		return out, fmt.Errorf("%w: expected 64 hex chars, got %d", ErrInvalidChallenge, len(challengeHex))
	}
	for i := 0; i < len(challengeHex); i++ {
		c := challengeHex[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return out, fmt.Errorf("%w: non-lowercase-hex character at index %d", ErrInvalidChallenge, i)
		}
	}
	if _, err := hex.Decode(out[:], []byte(challengeHex)); err != nil {
		return out, fmt.Errorf("%w: %v", ErrInvalidChallenge, err)
	}
	return out, nil
}

// TargetForWork computes floor(2^256 / work) using arbitrary-precision integers.
// Requires work >= 2 (target < 2^256) so 256-bit targets never overflow.
func TargetForWork(work uint64) (*big.Int, error) {
	if work < 2 {
		return nil, ErrInvalidWork
	}
	divisor := new(big.Int).SetUint64(work)
	return new(big.Int).Div(twoTo256, divisor), nil
}

// CheckDigestTarget returns true iff big-endian unsigned digest < target.
func CheckDigestTarget(digest [32]byte, target *big.Int) bool {
	if target == nil || target.Sign() <= 0 {
		return false
	}
	digestInt := new(big.Int).SetBytes(digest[:])
	return digestInt.Cmp(target) < 0
}

// Hash computes the 32-byte PoW digest for the given algorithm, challenge, and nonce.
func Hash(algo string, challenge [32]byte, nonce uint64) ([32]byte, error) {
	switch algo {
	case AlgoSHA256:
		return HashSHA256(challenge, nonce), nil
	case AlgoArgon2id:
		return HashArgon2id(challenge, nonce), nil
	default:
		return [32]byte{}, fmt.Errorf("%w: %q", ErrInvalidAlgorithm, algo)
	}
}

// VerifyShare decodes the 32-byte challengeHex, checks work >= 2, computes the
// digest for algo ("sha256-v1" or "argon2id-v1"), and checks digestInt < target.
func VerifyShare(algo string, challengeHex string, nonce uint64, work uint64) (bool, error) {
	challenge, err := DecodeChallengeHex(challengeHex)
	if err != nil {
		return false, err
	}
	target, err := TargetForWork(work)
	if err != nil {
		return false, err
	}
	digest, err := Hash(algo, challenge, nonce)
	if err != nil {
		return false, err
	}
	return CheckDigestTarget(digest, target), nil
}
