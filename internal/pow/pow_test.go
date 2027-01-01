package pow

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"math"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/argon2"
)

func TestGenerateAndDecodeChallengeHex(t *testing.T) {
	ch1, err := GenerateChallengeHex()
	if err != nil {
		t.Fatalf("GenerateChallengeHex failed: %v", err)
	}
	ch2, err := GenerateChallengeHex()
	if err != nil {
		t.Fatalf("GenerateChallengeHex failed: %v", err)
	}
	if ch1 == ch2 {
		t.Fatalf("expected distinct random challenges, got %q", ch1)
	}
	if len(ch1) != 64 || ch1 != strings.ToLower(ch1) {
		t.Fatalf("expected 64 lowercase hex chars, got %q", ch1)
	}
	decoded, err := DecodeChallengeHex(ch1)
	if err != nil {
		t.Fatalf("DecodeChallengeHex(%q) failed: %v", ch1, err)
	}
	if hex.EncodeToString(decoded[:]) != ch1 {
		t.Fatalf("round-trip mismatch: got %x, want %s", decoded, ch1)
	}
}

func TestDecodeChallengeHexRejectsMalformed(t *testing.T) {
	valid := strings.Repeat("ab", 32)
	cases := []struct {
		name string
		in   string
	}{
		{"empty", ""},
		{"short", strings.Repeat("ab", 31)},
		{"long", strings.Repeat("ab", 33)},
		{"uppercase", strings.ToUpper(valid)},
		{"mixed_case", "A" + valid[1:]},
		{"non_hex", "zz" + valid[2:]},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := DecodeChallengeHex(tc.in)
			if !errors.Is(err, ErrInvalidChallenge) {
				t.Fatalf("expected ErrInvalidChallenge for %s, got %v", tc.name, err)
			}
		})
	}
}

func TestTargetForWorkBoundaries(t *testing.T) {
	for _, w := range []uint64{0, 1} {
		if _, err := TargetForWork(w); !errors.Is(err, ErrInvalidWork) {
			t.Fatalf("TargetForWork(%d): expected ErrInvalidWork, got %v", w, err)
		}
	}

	// work == 2 => floor(2^256 / 2) == 2^255.
	t2, err := TargetForWork(2)
	if err != nil {
		t.Fatalf("TargetForWork(2) failed: %v", err)
	}
	want2 := new(big.Int).Lsh(big.NewInt(1), 255)
	if t2.Cmp(want2) != 0 {
		t.Fatalf("TargetForWork(2) = %x, want %x", t2, want2)
	}

	// work == 4 => 2^254.
	t4, err := TargetForWork(4)
	if err != nil {
		t.Fatalf("TargetForWork(4) failed: %v", err)
	}
	want4 := new(big.Int).Lsh(big.NewInt(1), 254)
	if t4.Cmp(want4) != 0 {
		t.Fatalf("TargetForWork(4) = %x, want %x", t4, want4)
	}

	// work == MaxUint64 => must not overflow and must match exact floor(2^256 / (2^64-1)).
	tMax, err := TargetForWork(math.MaxUint64)
	if err != nil {
		t.Fatalf("TargetForWork(MaxUint64) failed: %v", err)
	}
	if tMax.Sign() <= 0 {
		t.Fatalf("TargetForWork(MaxUint64) must be positive, got %v", tMax)
	}
	product := new(big.Int).Mul(tMax, new(big.Int).SetUint64(math.MaxUint64))
	two256 := new(big.Int).Lsh(big.NewInt(1), 256)
	remainder := new(big.Int).Sub(two256, product)
	if remainder.Sign() < 0 || remainder.Cmp(new(big.Int).SetUint64(math.MaxUint64)) >= 0 {
		t.Fatalf("invalid division remainder for MaxUint64: %v", remainder)
	}
}

func TestCheckDigestTargetBoundary(t *testing.T) {
	target, err := TargetForWork(8)
	if err != nil {
		t.Fatalf("TargetForWork(8): %v", err)
	}

	toDigest := func(v *big.Int) [32]byte {
		var d [32]byte
		b := v.Bytes()
		copy(d[32-len(b):], b)
		return d
	}

	minusOne := new(big.Int).Sub(target, big.NewInt(1))
	plusOne := new(big.Int).Add(target, big.NewInt(1))

	if !CheckDigestTarget(toDigest(minusOne), target) {
		t.Fatal("expected target - 1 to pass CheckDigestTarget")
	}
	if CheckDigestTarget(toDigest(target), target) {
		t.Fatal("expected target (exact equality) to fail CheckDigestTarget")
	}
	if CheckDigestTarget(toDigest(plusOne), target) {
		t.Fatal("expected target + 1 to fail CheckDigestTarget")
	}
}

func TestSHA256VectorAndVerifyShare(t *testing.T) {
	var challenge [32]byte
	for i := 0; i < 32; i++ {
		challenge[i] = byte(i)
	}
	const nonce uint64 = 42

	var rawInput [40]byte
	copy(rawInput[:32], challenge[:])
	binary.BigEndian.PutUint64(rawInput[32:], nonce)
	want := sha256.Sum256(rawInput[:])

	got := HashSHA256(challenge, nonce)
	if got != want {
		t.Fatalf("HashSHA256 mismatch: got %x, want %x", got, want)
	}

	// Independently verified SHA-256 of 0001..1f || 000000000000002a.
	const wantHex = "79513579350efb53b172672fa2478769a02f7b595f13be455a85140eba3b7951"
	if hex.EncodeToString(got[:]) != wantHex {
		t.Fatalf("SHA256 deterministic vector mismatch: got %x, want %s", got, wantHex)
	}

	challengeHex := hex.EncodeToString(challenge[:])
	// Find a nonce passing work=16 for deterministic VerifyShare check.
	var winningNonce uint64
	found := false
	target16, err := TargetForWork(16)
	if err != nil {
		t.Fatalf("TargetForWork(16): %v", err)
	}
	for n := uint64(0); n < 10000; n++ {
		if CheckDigestTarget(HashSHA256(challenge, n), target16) {
			winningNonce = n
			found = true
			break
		}
	}
	if !found {
		t.Fatal("failed to find sha256 share for work=16 within 10000 nonces")
	}

	ok, err := VerifyShare(AlgoSHA256, challengeHex, winningNonce, 16)
	if err != nil || !ok {
		t.Fatalf("VerifyShare(%s, %d, 16) = (%v, %v), want (true, nil)", AlgoSHA256, winningNonce, ok, err)
	}

	// Verify work < 2 is rejected even when digest would otherwise be small.
	if _, err := VerifyShare(AlgoSHA256, challengeHex, winningNonce, 1); !errors.Is(err, ErrInvalidWork) {
		t.Fatalf("VerifyShare with work=1 expected ErrInvalidWork, got %v", err)
	}
	if _, err := VerifyShare("unknown-v1", challengeHex, winningNonce, 16); !errors.Is(err, ErrInvalidAlgorithm) {
		t.Fatalf("VerifyShare with unknown algo expected ErrInvalidAlgorithm, got %v", err)
	}
}

func TestArgon2idVectorAndVerifyShare(t *testing.T) {
	var challenge [32]byte
	for i := 0; i < 32; i++ {
		challenge[i] = byte(0xa0 + i)
	}
	const nonce uint64 = 1337

	var rawInput [40]byte
	copy(rawInput[:32], challenge[:])
	binary.BigEndian.PutUint64(rawInput[32:], nonce)
	wantSlice := argon2.IDKey(rawInput[:], rawInput[:16], 1, 16384, 1, 32)

	got := HashArgon2id(challenge, nonce)
	if !bytes.Equal(got[:], wantSlice) {
		t.Fatalf("HashArgon2id mismatch: got %x, want %x", got, wantSlice)
	}

	// Verify VerifyShare parity with target computed from digest.
	challengeHex := hex.EncodeToString(challenge[:])
	target2, err := TargetForWork(2)
	if err != nil {
		t.Fatalf("TargetForWork(2): %v", err)
	}
	expectedPass := new(big.Int).SetBytes(got[:]).Cmp(target2) < 0
	ok, err := VerifyShare(AlgoArgon2id, challengeHex, nonce, 2)
	if err != nil {
		t.Fatalf("VerifyShare(argon2id-v1) failed: %v", err)
	}
	if ok != expectedPass {
		t.Fatalf("VerifyShare(argon2id-v1) = %v, want %v", ok, expectedPass)
	}

	// Compute a tight work threshold right around got so pass/fail boundary is tested on Argon2id.
	digestInt := new(big.Int).SetBytes(got[:])
	if digestInt.Sign() > 0 {
		two256 := new(big.Int).Lsh(big.NewInt(1), 256)
		impliedWork := new(big.Int).Div(two256, digestInt)
		if impliedWork.IsUint64() && impliedWork.Uint64() >= 3 {
			w := impliedWork.Uint64()
			// For work = w - 1, target = floor(2^256 / (w-1)) > digestInt -> must pass.
			passOK, err := VerifyShare(AlgoArgon2id, challengeHex, nonce, w-1)
			if err != nil || !passOK {
				t.Fatalf("expected VerifyShare with work=%d to pass, got (%v, %v)", w-1, passOK, err)
			}
			// For work = w + 1, target = floor(2^256 / (w+1)) < digestInt -> must fail.
			failOK, err := VerifyShare(AlgoArgon2id, challengeHex, nonce, w+1)
			if err != nil || failOK {
				t.Fatalf("expected VerifyShare with work=%d to fail, got (%v, %v)", w+1, failOK, err)
			}
		}
	}
}

func TestArgon2idWASMParityWithNode(t *testing.T) {
	nodePath, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed; skipping WASM parity test")
	}

	goRootBytes, err := exec.Command("go", "env", "GOROOT").Output()
	if err != nil {
		t.Fatalf("go env GOROOT failed: %v", err)
	}
	wasmExecPath := filepath.Join(strings.TrimSpace(string(goRootBytes)), "lib", "wasm", "wasm_exec.js")
	if _, err := os.Stat(wasmExecPath); err != nil {
		t.Skipf("wasm_exec.js not found at %s: %v", wasmExecPath, err)
	}

	tmpDir := t.TempDir()
	wasmPath := filepath.Join(tmpDir, "argon2id.wasm")

	buildCmd := exec.Command("go", "build", "-trimpath", "-ldflags=-s -w", "-o", wasmPath, "../../cmd/argon2wasm")
	buildCmd.Env = append(os.Environ(), "GOOS=js", "GOARCH=wasm")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("failed to build argon2wasm: %v\n%s", err, out)
	}

	type vector struct {
		challengeHex string
		nonce        uint64
		wantHex      string
	}
	vectors := []vector{
		{
			challengeHex: "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
			nonce:        0,
		},
		{
			challengeHex: "ffffffffffffffffffffffffffffffff00000000000000000000000000000001",
			nonce:        42,
		},
		{
			challengeHex: "a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf",
			nonce:        math.MaxUint64,
		},
	}

	var scriptArgs []string
	scriptArgs = append(scriptArgs, wasmExecPath, wasmPath)
	for i := range vectors {
		ch, err := DecodeChallengeHex(vectors[i].challengeHex)
		if err != nil {
			t.Fatalf("DecodeChallengeHex: %v", err)
		}
		digest := HashArgon2id(ch, vectors[i].nonce)
		vectors[i].wantHex = hex.EncodeToString(digest[:])
		var nonceBuf [8]byte
		binary.BigEndian.PutUint64(nonceBuf[:], vectors[i].nonce)
		scriptArgs = append(scriptArgs, vectors[i].challengeHex, hex.EncodeToString(nonceBuf[:]))
	}

	nodeScriptPath := filepath.Join(tmpDir, "verify_wasm.js")
	nodeScript := `
const fs = require('fs');
const [wasmExecPath, wasmPath, ...pairs] = process.argv.slice(2);
require(wasmExecPath);

(async () => {
  const go = new globalThis.Go();
  const wasmBytes = fs.readFileSync(wasmPath);
  const { instance } = await WebAssembly.instantiate(wasmBytes, go.importObject);
  const runPromise = go.run(instance);
  // Allow Go main() to initialize globals before returning.
  for (let i = 0; i < 100 && !globalThis.__tazArgon2idReady; i++) {
    await new Promise((r) => setTimeout(r, 10));
  }
  if (!globalThis.__tazArgon2idReady || typeof globalThis.__tazArgon2idHash !== 'function') {
    throw new Error('WASM did not register __tazArgon2idReady / __tazArgon2idHash');
  }
  const results = [];
  for (let i = 0; i < pairs.length; i += 2) {
    const ch = Uint8Array.from(Buffer.from(pairs[i], 'hex'));
    const nonce = Uint8Array.from(Buffer.from(pairs[i + 1], 'hex'));
    const out = globalThis.__tazArgon2idHash(ch, nonce);
    if (!(out instanceof Uint8Array) || out.length !== 32) {
      throw new Error('unexpected output from __tazArgon2idHash');
    }
    results.push(Buffer.from(out).toString('hex'));
  }
  console.log(JSON.stringify(results));
  process.exit(0);
})().catch((err) => {
  console.error(err);
  process.exit(1);
});
`
	if err := os.WriteFile(nodeScriptPath, []byte(nodeScript), 0o600); err != nil {
		t.Fatalf("write node script: %v", err)
	}

	cmd := exec.Command(nodePath, append([]string{nodeScriptPath}, scriptArgs...)...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("node WASM parity check failed: %v\n%s", err, out)
	}

	// Verify exact JSON array matches Go HashArgon2id outputs.
	trimmed := strings.TrimSpace(string(out))
	for i, v := range vectors {
		if !strings.Contains(trimmed, `"`+v.wantHex+`"`) {
			t.Fatalf("vector %d mismatch: node output %s does not contain Go digest %s", i, trimmed, v.wantHex)
		}
	}
}
