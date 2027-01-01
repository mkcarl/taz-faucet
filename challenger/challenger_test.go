package challenger

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/taz-faucet/taz-faucet/internal/api"
	"github.com/taz-faucet/taz-faucet/internal/config"
	"github.com/taz-faucet/taz-faucet/internal/pow"
	"github.com/taz-faucet/taz-faucet/internal/storage"
	"github.com/taz-faucet/taz-faucet/internal/wallet"
	"github.com/taz-faucet/taz-faucet/internal/zcash"
)

// --- Independent Address Encoding Helpers for Adversarial Probing ---

const (
	bech32Charset  = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
	base58Alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
	bech32mConst   = uint32(0x2bc830a3)
)

var bech32Gen = [5]uint32{0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3}

func testPolymod(values []byte) uint32 {
	chk := uint32(1)
	for _, v := range values {
		top := chk >> 25
		chk = ((chk & 0x1ffffff) << 5) ^ uint32(v)
		for i := 0; i < 5; i++ {
			if (top>>uint(i))&1 == 1 {
				chk ^= bech32Gen[i]
			}
		}
	}
	return chk
}

func testHRPExpand(hrp string) []byte {
	out := make([]byte, 0, len(hrp)*2+1)
	for i := 0; i < len(hrp); i++ {
		out = append(out, hrp[i]>>5)
	}
	out = append(out, 0)
	for i := 0; i < len(hrp); i++ {
		out = append(out, hrp[i]&31)
	}
	return out
}

func testBech32Encode(hrp string, data5 []byte, bech32m bool) string {
	vals := append(testHRPExpand(hrp), data5...)
	vals = append(vals, 0, 0, 0, 0, 0, 0)
	target := uint32(1)
	if bech32m {
		target = bech32mConst
	}
	pm := testPolymod(vals) ^ target
	var b strings.Builder
	b.WriteString(hrp)
	b.WriteByte('1')
	for _, d := range data5 {
		b.WriteByte(bech32Charset[d])
	}
	for i := 0; i < 6; i++ {
		b.WriteByte(bech32Charset[(pm>>uint(5*(5-i)))&31])
	}
	return b.String()
}

func testConvertBits8To5(data []byte) []byte {
	acc := uint32(0)
	bits := uint(0)
	var out []byte
	for _, v := range data {
		acc = (acc << 8) | uint32(v)
		bits += 8
		for bits >= 5 {
			bits -= 5
			out = append(out, byte((acc>>bits)&31))
		}
	}
	if bits > 0 {
		out = append(out, byte((acc<<(5-bits))&31))
	}
	return out
}

func testBase58CheckEncode(payload []byte) string {
	h1 := sha256.Sum256(payload)
	h2 := sha256.Sum256(h1[:])
	full := append(append([]byte(nil), payload...), h2[:4]...)

	var digits []byte
	for _, b := range full {
		carry := int(b)
		for j := 0; j < len(digits); j++ {
			carry += int(digits[j]) << 8
			digits[j] = byte(carry % 58)
			carry /= 58
		}
		for carry > 0 {
			digits = append(digits, byte(carry%58))
			carry /= 58
		}
	}
	var out strings.Builder
	for _, b := range full {
		if b != 0 {
			break
		}
		out.WriteByte('1')
	}
	for i := len(digits) - 1; i >= 0; i-- {
		out.WriteByte(base58Alphabet[digits[i]])
	}
	return out.String()
}

func makeTMAddr(seed byte) string {
	payload := make([]byte, 22)
	payload[0] = 0x1D
	payload[1] = 0x25
	for i := 2; i < 22; i++ {
		payload[i] = seed + byte(i)
	}
	return testBase58CheckEncode(payload)
}

func makeT2Addr(seed byte) string {
	payload := make([]byte, 22)
	payload[0] = 0x1C
	payload[1] = 0xBA
	for i := 2; i < 22; i++ {
		payload[i] = seed + byte(i)
	}
	return testBase58CheckEncode(payload)
}

func makeSaplingTestnetAddr(raw []byte) string {
	return testBech32Encode("ztestsapling", testConvertBits8To5(raw), false)
}

func chBlake2bPerson(digestSize int, person [16]byte, data []byte) []byte {
	iv := [8]uint64{
		0x6a09e667f3bcc908, 0xbb67ae8584caa73b,
		0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
		0x510e527fade682d1, 0x9b05688c2b3e6c1f,
		0x1f83d9abfb41bd6b, 0x5be0cd19137e2179,
	}
	sigma := [12][16]uint8{
		{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15},
		{14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3},
		{11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4},
		{7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8},
		{9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13},
		{2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9},
		{12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11},
		{13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10},
		{6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5},
		{10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0},
		{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15},
		{14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3},
	}
	rotr := func(v uint64, n uint) uint64 { return (v >> n) | (v << (64 - n)) }
	g := func(v *[16]uint64, a, b, c, d int, x, y uint64) {
		v[a] = v[a] + v[b] + x
		v[d] = rotr(v[d]^v[a], 32)
		v[c] = v[c] + v[d]
		v[b] = rotr(v[b]^v[c], 24)
		v[a] = v[a] + v[b] + y
		v[d] = rotr(v[d]^v[a], 16)
		v[c] = v[c] + v[d]
		v[b] = rotr(v[b]^v[c], 63)
	}
	compress := func(h *[8]uint64, block *[128]byte, tLow, tHigh uint64, last bool) {
		var m [16]uint64
		for i := 0; i < 16; i++ {
			m[i] = binary.LittleEndian.Uint64(block[i*8 : i*8+8])
		}
		var v [16]uint64
		copy(v[:8], h[:])
		copy(v[8:], iv[:])
		v[12] ^= tLow
		v[13] ^= tHigh
		if last {
			v[14] = ^v[14]
		}
		for r := 0; r < 12; r++ {
			s := &sigma[r]
			g(&v, 0, 4, 8, 12, m[s[0]], m[s[1]])
			g(&v, 1, 5, 9, 13, m[s[2]], m[s[3]])
			g(&v, 2, 6, 10, 14, m[s[4]], m[s[5]])
			g(&v, 3, 7, 11, 15, m[s[6]], m[s[7]])
			g(&v, 0, 5, 10, 15, m[s[8]], m[s[9]])
			g(&v, 1, 6, 11, 12, m[s[10]], m[s[11]])
			g(&v, 2, 7, 8, 13, m[s[12]], m[s[13]])
			g(&v, 3, 4, 9, 14, m[s[14]], m[s[15]])
		}
		for i := 0; i < 8; i++ {
			h[i] ^= v[i] ^ v[i+8]
		}
	}

	h := iv
	h[0] ^= uint64(digestSize) | (1 << 16) | (1 << 24)
	h[6] ^= binary.LittleEndian.Uint64(person[0:8])
	h[7] ^= binary.LittleEndian.Uint64(person[8:16])

	var tLow, tHigh uint64
	var block [128]byte
	for len(data) > 128 {
		copy(block[:], data[:128])
		data = data[128:]
		tLow += 128
		if tLow < 128 {
			tHigh++
		}
		compress(&h, &block, tLow, tHigh, false)
	}
	block = [128]byte{}
	copy(block[:], data)
	tLow += uint64(len(data))
	if tLow < uint64(len(data)) {
		tHigh++
	}
	compress(&h, &block, tLow, tHigh, true)

	var out [64]byte
	for i := 0; i < 8; i++ {
		binary.LittleEndian.PutUint64(out[i*8:i*8+8], h[i])
	}
	return out[:digestSize]
}

func testF4Jumble(t *testing.T, m []byte) []byte {
	t.Helper()
	lM := len(m)
	lL := lM / 2
	if lL > 64 {
		lL = 64
	}
	lR := lM - lL

	hFn := func(i uint8, u []byte) []byte {
		var pers [16]byte
		copy(pers[:13], "UA_F4Jumble_H")
		pers[13] = i
		return chBlake2bPerson(lL, pers, u)
	}
	gFn := func(i uint8, u []byte) []byte {
		blocks := (lR + 63) / 64
		var out []byte
		for j := 0; j < blocks; j++ {
			var pers [16]byte
			copy(pers[:13], "UA_F4Jumble_G")
			pers[13] = i
			binary.LittleEndian.PutUint16(pers[14:16], uint16(j))
			out = append(out, chBlake2bPerson(64, pers, u)...)
		}
		return out[:lR]
	}
	xor := func(a, b []byte) []byte {
		out := make([]byte, len(a))
		for i := range a {
			out[i] = a[i] ^ b[i]
		}
		return out
	}

	a, b := m[:lL], m[lL:]
	x := xor(b, gFn(0, a))
	y := xor(a, hFn(0, x))
	d := xor(x, gFn(1, y))
	c := xor(y, hFn(1, d))
	return append(c, d...)
}

func appendCS(dst []byte, v uint64) []byte {
	switch {
	case v < 253:
		return append(dst, byte(v))
	case v <= 0xffff:
		dst = append(dst, 253)
		var b [2]byte
		binary.LittleEndian.PutUint16(b[:], uint16(v))
		return append(dst, b[:]...)
	case v <= 0xffffffff:
		dst = append(dst, 254)
		var b [4]byte
		binary.LittleEndian.PutUint32(b[:], uint32(v))
		return append(dst, b[:]...)
	default:
		dst = append(dst, 255)
		var b [8]byte
		binary.LittleEndian.PutUint64(b[:], v)
		return append(dst, b[:]...)
	}
}

type uaTLV struct {
	tc  uint64
	val []byte
}

func buildTestnetUA(t *testing.T, hrp string, items []uaTLV) string {
	t.Helper()
	var plain []byte
	for _, it := range items {
		plain = appendCS(plain, it.tc)
		plain = appendCS(plain, uint64(len(it.val)))
		plain = append(plain, it.val...)
	}
	var pad [16]byte
	copy(pad[:], hrp)
	plain = append(plain, pad[:]...)
	jumbled := testF4Jumble(t, plain)
	return testBech32Encode(hrp, testConvertBits8To5(jumbled), true)
}

// --- 1. ZIP-316 & Zcash Address Validation Probes ---

func TestChallenger_ZcashAddressEdgeCases(t *testing.T) {
	p2pkh := bytes.Repeat([]byte{0x12}, 20)
	p2sh := bytes.Repeat([]byte{0x34}, 20)
	sapling := bytes.Repeat([]byte{0x56}, 43)
	orchard := bytes.Repeat([]byte{0x78}, 43)

	// 1. Exact 512-char UA must PASS; exact 513-char UA must FAIL.
	// "utest" (5) + "1" (1) + 500 data5 chars + 6 checksum = 512 chars.
	// 500 * 5 = 2500 bits => 312 bytes (2496 bits, 4 zero pad bits).
	// plain = orchard(1+1+43=45) + exp_0xFFFA(3+1+247=251) + hrpPad(16) = 312 bytes.
	ua512 := buildTestnetUA(t, "utest", []uaTLV{
		{tc: 0x03, val: orchard},
		{tc: 0xFFFA, val: bytes.Repeat([]byte{0xaa}, 247)},
	})
	if len(ua512) != 512 {
		t.Fatalf("expected 512-char UA, got %d", len(ua512))
	}
	parsed512, err := zcash.ValidateTestnetAddress(ua512)
	if err != nil {
		t.Fatalf("512-char valid UA rejected: %v", err)
	}
	if parsed512.PaidReceiverType != zcash.ReceiverOrchard || !bytes.Equal(parsed512.PaidReceiverRaw, orchard) {
		t.Fatalf("unexpected 512-char parse: %+v", parsed512)
	}

	// 313 bytes => 2504 bits => 501 data5 chars => 513 chars total => MUST reject.
	ua513 := buildTestnetUA(t, "utest", []uaTLV{
		{tc: 0x03, val: orchard},
		{tc: 0xFFFA, val: bytes.Repeat([]byte{0xaa}, 248)},
	})
	if len(ua513) != 513 {
		t.Fatalf("expected 513-char UA, got %d", len(ua513))
	}
	if _, err := zcash.ValidateTestnetAddress(ua513); err == nil {
		t.Fatal("expected 513-char UA to be rejected")
	}

	// 2. Trailing non-zero padding bits & excess 5-bit padding group in Bech32 (Sapling) & Bech32m (UA).
	sap5 := testConvertBits8To5(sapling)
	// 43*8 = 344 bits, 69*5 = 345 bits => last 5-bit group has 1 trailing pad bit (LSB).
	sapBadPad := append([]byte(nil), sap5...)
	sapBadPad[len(sapBadPad)-1] ^= 0x01
	if _, err := zcash.ValidateTestnetAddress(testBech32Encode("ztestsapling", sapBadPad, false)); err == nil {
		t.Fatal("expected Sapling Bech32 with non-zero trailing padding bit to be rejected")
	}
	sapExcessPad := append(append([]byte(nil), sap5...), 0x00)
	if _, err := zcash.ValidateTestnetAddress(testBech32Encode("ztestsapling", sapExcessPad, false)); err == nil {
		t.Fatal("expected Sapling Bech32 with excess zero 5-bit group to be rejected")
	}

	// Same for Bech32m UA (orchard(45) + hrpPad(16) = 61 bytes = 488 bits => 98*5 = 490 bits, 2 trailing pad bits).
	var plain61 []byte
	plain61 = appendCS(plain61, 0x03)
	plain61 = appendCS(plain61, 43)
	plain61 = append(plain61, orchard...)
	var pad16 [16]byte
	copy(pad16[:], "utest")
	plain61 = append(plain61, pad16[:]...)
	j61 := testF4Jumble(t, plain61)
	ua5 := testConvertBits8To5(j61)
	uaBadPad := append([]byte(nil), ua5...)
	uaBadPad[len(uaBadPad)-1] ^= 0x01
	if _, err := zcash.ValidateTestnetAddress(testBech32Encode("utest", uaBadPad, true)); err == nil {
		t.Fatal("expected UA Bech32m with non-zero trailing padding bit to be rejected")
	}
	uaExcessPad := append(append([]byte(nil), ua5...), 0x00)
	if _, err := zcash.ValidateTestnetAddress(testBech32Encode("utest", uaExcessPad, true)); err == nil {
		t.Fatal("expected UA Bech32m with excess zero 5-bit group to be rejected")
	}

	// 3. Non-canonical CompactSize encodings (all 3 non-canonical widths: 0xFD, 0xFE, 0xFF).
	for _, tc := range []struct {
		name string
		cs   []byte
	}{
		{"16bit_for_3", []byte{253, 0x03, 0x00}},
		{"32bit_for_3", []byte{254, 0x03, 0x00, 0x00, 0x00}},
		{"64bit_for_3", []byte{255, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}},
	} {
		var p []byte
		p = append(p, tc.cs...)
		p = appendCS(p, 43)
		p = append(p, orchard...)
		p = append(p, pad16[:]...)
		addr := testBech32Encode("utest", testConvertBits8To5(testF4Jumble(t, p)), true)
		if _, err := zcash.ValidateTestnetAddress(addr); err == nil {
			t.Fatalf("expected non-canonical CompactSize (%s) to be rejected", tc.name)
		}
	}

	// 4. ZIP-316 metadata typecodes (0xC0..0xFC) & >0x02000000 rejected; 0x04 receiver + Orchard accepted.
	for _, metaTC := range []uint64{0xC0, 0xDF, 0xE0, 0xE1, 0xFC} {
		addr := buildTestnetUA(t, "utest", []uaTLV{
			{tc: 0x03, val: orchard},
			{tc: metaTC, val: []byte{1, 2, 3, 4}},
		})
		if _, err := zcash.ValidateTestnetAddress(addr); err == nil {
			t.Fatalf("expected metadata typecode 0x%x to be rejected", metaTC)
		}
	}
	if _, err := zcash.ValidateTestnetAddress(buildTestnetUA(t, "utest", []uaTLV{
		{tc: 0x03, val: orchard},
		{tc: 0x02000001, val: []byte{1, 2, 3, 4}},
	})); err == nil {
		t.Fatal("expected typecode 0x02000001 to be rejected")
	}
	// Non-metadata unknown receiver typecode 0x04 alongside Orchard is ignored per ZIP-316 forward-compat.
	if parsed04, err := zcash.ValidateTestnetAddress(buildTestnetUA(t, "utest", []uaTLV{
		{tc: 0x03, val: orchard},
		{tc: 0x04, val: bytes.Repeat([]byte{0x99}, 20)},
	})); err != nil || parsed04.PaidReceiverType != zcash.ReceiverOrchard {
		t.Fatalf("expected UA with 0x04 + Orchard to validate as Orchard, got %+v err=%v", parsed04, err)
	}

	// 5. Duplicate, out-of-order, P2PKH+P2SH, transparent-only UAs.
	negUAs := []struct {
		name  string
		items []uaTLV
	}{
		{"duplicate_orchard", []uaTLV{{0x03, orchard}, {0x03, orchard}}},
		{"out_of_order_orchard_sapling", []uaTLV{{0x03, orchard}, {0x02, sapling}}},
		{"out_of_order_p2sh_p2pkh", []uaTLV{{0x01, p2sh}, {0x00, p2pkh}, {0x03, orchard}}},
		{"p2pkh_and_p2sh", []uaTLV{{0x00, p2pkh}, {0x01, p2sh}, {0x03, orchard}}},
		{"transparent_only_p2pkh", []uaTLV{{0x00, p2pkh}, {0xFFFA, bytes.Repeat([]byte{0xbb}, 20)}}},
		{"transparent_only_p2sh", []uaTLV{{0x01, p2sh}, {0xFFFA, bytes.Repeat([]byte{0xbb}, 20)}}},
	}
	for _, tc := range negUAs {
		if _, err := zcash.ValidateTestnetAddress(buildTestnetUA(t, "utest", tc.items)); err == nil {
			t.Fatalf("expected %s UA to be rejected", tc.name)
		}
	}

	// 6. Mixed-case, whitespace, null byte, TEX, regtest, mainnet, Sprout, viewing keys.
	validUA := buildTestnetUA(t, "utest", []uaTLV{{0x03, orchard}})
	validSap := makeSaplingTestnetAddr(sapling)
	validTM := makeTMAddr(1)
	validT2 := makeT2Addr(2)
	for _, okAddr := range []string{validUA, validSap, validTM, validT2} {
		if _, err := zcash.ValidateTestnetAddress(okAddr); err != nil {
			t.Fatalf("expected valid address %q to pass, got %v", okAddr, err)
		}
	}

	rejects := []string{
		"Utest" + validUA[5:],
		validUA[:10] + strings.ToUpper(validUA[10:15]) + validUA[15:],
		"Ztestsapling" + validSap[12:],
		validSap[:16] + strings.ToUpper(validSap[16:20]) + validSap[20:],
		" " + validUA,
		validUA + "\t",
		validTM + "\n",
		validSap + "\x00",
		validT2 + "\x7f",
		testBech32Encode("tex", testConvertBits8To5(p2pkh), true),
		testBech32Encode("textest", testConvertBits8To5(p2pkh), true),
		testBech32Encode("zregtestsapling", testConvertBits8To5(sapling), false),
		buildTestnetUA(t, "uregtest", []uaTLV{{0x03, orchard}}),
		buildTestnetUA(t, "u", []uaTLV{{0x03, orchard}}),
		testBech32Encode("zs", testConvertBits8To5(sapling), false),
		testBase58CheckEncode(append([]byte{0x1C, 0xB8}, p2pkh...)), // t1 mainnet P2PKH
		testBase58CheckEncode(append([]byte{0x1C, 0xBD}, p2sh...)),  // t3 mainnet P2SH
		testBase58CheckEncode(append([]byte{0x16, 0x9A}, make([]byte, 64)...)), // zc Sprout
		testBase58CheckEncode(append([]byte{0x16, 0xB6}, make([]byte, 64)...)), // zt Sprout testnet
		"uviewtest1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq",
		"zxviewtestsapling1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq",
		"zviewtestsapling1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq",
	}
	for _, bad := range rejects {
		if _, err := zcash.ValidateTestnetAddress(bad); err == nil {
			t.Errorf("expected rejection for %q", bad)
		}
	}
}

// --- 2. Wallet RPC Wire Format & Scientific Notation / Dust / Privacy Invariants ---

func TestChallenger_WalletRPCWireInvariants(t *testing.T) {
	nodeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer nodeSrv.Close()

	var mu sync.Mutex
	var capturedPayloads []string

	walletSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var req struct {
			Method string            `json:"method"`
			Params []json.RawMessage `json:"params"`
		}
		if err := json.Unmarshal(body, &req); err != nil {
			t.Fatal(err)
		}
		w.Header().Set("Content-Type", "application/json")
		switch req.Method {
		case "z_getaddressforaccount":
			_, _ = io.WriteString(w, `{"result":"utest1faucetaccount","error":null,"id":1}`)
		case "z_sendmany":
			mu.Lock()
			capturedPayloads = append(capturedPayloads, string(body))
			mu.Unlock()
			_, _ = io.WriteString(w, `{"result":"opid-wire-1","error":null,"id":2}`)
		case "getwalletinfo":
			_, _ = io.WriteString(w, `{"result":{"synced_height":3000000},"error":null,"id":3}`)
		case "z_listunspent":
			if string(req.Params[0]) == "1" {
				// Probe exact precision + dust boundary (24,999 vs 25,000 zat)
				_, _ = io.WriteString(w, `{"result":[
					{"account":0,"amount":0.00000001,"confirmations":1,"spendable":true},
					{"account":0,"amount":1.23456789,"confirmations":1,"spendable":true},
					{"account":0,"amount":0.00024999,"confirmations":1,"spendable":true},
					{"account":0,"amount":0.00025000,"confirmations":1,"spendable":true}
				],"error":null,"id":4}`)
			} else {
				_, _ = io.WriteString(w, `{"result":[],"error":null,"id":5}`)
			}
		}
	}))
	defer walletSrv.Close()

	client, err := wallet.NewRPCClient(config.Config{
		ZcashNodeRPCURL:   nodeSrv.URL,
		ZcashWalletRPCURL: walletSrv.URL,
		ZcashAccount:      0,
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	st, err := client.GetWalletStatus(ctx, 25_000)
	if err != nil {
		t.Fatalf("GetWalletStatus: %v", err)
	}
	wantSpendable := int64(1 + 123_456_789 + 24_999 + 25_000)
	if st.SpendableZat != wantSpendable {
		t.Fatalf("SpendableZat = %d, want %d", st.SpendableZat, wantSpendable)
	}
	// Only 1.23456789 and 0.00025000 are >= 25_000 zat.
	if st.ReadyNoteCount != 2 {
		t.Fatalf("ReadyNoteCount = %d, want 2 (dust < 25000 must be excluded)", st.ReadyNoteCount)
	}

	// Verify 1 zatoshi and 1.23456789 TAZ wire formatting without float rounding + fee=null + memo omission on transparent.
	if _, err := client.SendClaim(ctx, wallet.SendClaimRequest{
		Address:      "utest1dest",
		ReceiverType: zcash.ReceiverOrchard,
		AmountZat:    1,
		MemoHex:      "deadbeef",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := client.SendClaim(ctx, wallet.SendClaimRequest{
		Address:      "tmTransparent",
		ReceiverType: zcash.ReceiverP2PKH,
		AmountZat:    123_456_789,
		MemoHex:      "deadbeef",
	}); err != nil {
		t.Fatal(err)
	}

	mu.Lock()
	defer mu.Unlock()
	if !strings.Contains(capturedPayloads[0], `"amount":0.00000001`) ||
		!strings.Contains(capturedPayloads[0], `,1,null,"FullPrivacy"]`) ||
		!strings.Contains(capturedPayloads[0], `"memo":"deadbeef"`) {
		t.Fatalf("unexpected 1-zat Orchard wire payload: %s", capturedPayloads[0])
	}
	if !strings.Contains(capturedPayloads[1], `"amount":1.23456789`) ||
		!strings.Contains(capturedPayloads[1], `,1,null,"AllowRevealedRecipients"]`) ||
		strings.Contains(capturedPayloads[1], `"memo"`) {
		t.Fatalf("unexpected transparent wire payload: %s", capturedPayloads[1])
	}
}

func TestChallenger_ZalletListUnspentAndScientificNotation(t *testing.T) {
	nodeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer nodeSrv.Close()

	walletSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var req struct {
			Method string            `json:"method"`
			Params []json.RawMessage `json:"params"`
		}
		if err := json.Unmarshal(body, &req); err != nil {
			t.Fatal(err)
		}
		w.Header().Set("Content-Type", "application/json")
		switch req.Method {
		case "getwalletinfo":
			_, _ = io.WriteString(w, `{"result":{"synced_height":3000001},"error":null,"id":1}`)
		case "z_listunspent":
			if string(req.Params[0]) == "1" {
				// Mix Zallet schema (value, valueZat, is_watch_only, account_uuid) + scientific notation 1e-8 + watch-only + omitted spendable/is_watch_only.
				_, _ = io.WriteString(w, `{"result":[
					{"account_uuid":"uuid-1","value":0.25,"valueZat":25000000,"confirmations":3,"is_watch_only":false},
					{"account_uuid":"uuid-1","value":1e-8,"confirmations":2,"is_watch_only":false},
					{"account":0,"amount":1e-8,"valueZat":1,"confirmations":2,"spendable":true},
					{"account_uuid":"uuid-1","value":0.50,"valueZat":50000000,"confirmations":2,"is_watch_only":true},
					{"account":0,"amount":0.50,"confirmations":2,"spendable":false,"is_watch_only":false},
					{"account":0,"amount":0.50,"confirmations":2}
				],"error":null,"id":2}`)
			} else {
				_, _ = io.WriteString(w, `{"result":[
					{"account_uuid":"uuid-1","value":0.10,"valueZat":10000000,"confirmations":0,"is_watch_only":false},
					{"account_uuid":"uuid-1","value":0.99,"valueZat":99000000,"confirmations":0,"is_watch_only":true}
				],"error":null,"id":3}`)
			}
		}
	}))
	defer walletSrv.Close()

	client, err := wallet.NewRPCClient(config.Config{
		ZcashNodeRPCURL:   nodeSrv.URL,
		ZcashWalletRPCURL: walletSrv.URL,
		ZcashAccount:      0,
	})
	if err != nil {
		t.Fatal(err)
	}

	st, err := client.GetWalletStatus(context.Background(), 20_025_000)
	if err != nil {
		t.Fatalf("GetWalletStatus(zallet): %v", err)
	}
	if want := int64(25_000_000 + 1 + 1); st.SpendableZat != want {
		t.Fatalf("SpendableZat = %d, want %d", st.SpendableZat, want)
	}
	if st.UnconfirmedZat != 10_000_000 {
		t.Fatalf("UnconfirmedZat = %d, want 10000000", st.UnconfirmedZat)
	}
	if st.ReadyNoteCount != 1 {
		t.Fatalf("ReadyNoteCount = %d, want 1", st.ReadyNoteCount)
	}
}

func TestChallenger_RequeueClearsOpID(t *testing.T) {
	cfg := challengerTestConfig(t, false, config.PoWAlgorithmSHA256)
	store, err := storage.OpenSQLite(context.Background(), cfg.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	now := int64(1_700_000_000)
	c, err := store.EnqueueDirectClaim(context.Background(), storage.DirectClaimParams{
		ID:                 "requeue-opid-1",
		Address:            makeTMAddr(55),
		ReceiverType:       "p2pkh",
		ReceiverKey:        "rk-requeue-opid",
		ClaimIPKey:         "ip-requeue-opid",
		AmountZat:          10_000_000,
		CooldownSeconds:    86400,
		DailyCapZat:        1_000_000_000,
		IPv6PrefixDailyMax: 10,
		MaxPendingClaims:   50,
		Now:                now,
	})
	if err != nil {
		t.Fatal(err)
	}

	leased, err := store.AcquireNextClaim(context.Background(), "w1", 60, now)
	if err != nil || leased == nil {
		t.Fatalf("AcquireNextClaim: %v", err)
	}
	if err := store.RecordOpID(context.Background(), leased.Lease(), "opid-stale-1", now+1); err != nil {
		t.Fatalf("RecordOpID: %v", err)
	}
	if err := store.RequeueClaim(context.Background(), leased.Lease(), now+10, true, "transient", now+2); err != nil {
		t.Fatalf("RequeueClaim: %v", err)
	}

	got, err := store.GetClaim(context.Background(), c.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != storage.ClaimStatusQueued || got.OpID != "" {
		t.Fatalf("expected queued with cleared OpID, got status=%s opid=%q", got.Status, got.OpID)
	}
}

// --- 3. HTTP / CSP / Proxy Spoofing / IPv4-Mapped IPv6 / PoW / Argon2id WASM / Concurrency ---

func challengerTestConfig(t *testing.T, powEnabled bool, algo string) config.Config {
	t.Helper()
	return config.Config{
		AppMode:                   config.ModeAll,
		ListenAddr:                "127.0.0.1:8080",
		DBPath:                    filepath.Join(t.TempDir(), "challenger.db"),
		WalletDriver:              config.WalletDriverMock,
		ShieldedMemo:              "Sent by taz-faucet",
		ShieldedMemoHex:           hex.EncodeToString([]byte("Sent by taz-faucet")),
		FixedClaimZat:             10_000_000,
		PoWEnabled:                powEnabled,
		PoWAlgorithm:              algo,
		BaseShareWork:             2,
		ShareRewardZat:            125_000,
		MaxClaimZat:               20_000_000,
		MinPayoutZat:              125_000,
		MinMaxClaimSeconds:        0,
		SessionTTLSeconds:         1800,
		SessionClaimGraceSeconds:  120,
		ClaimCooldownSeconds:      86400,
		DailyCapZat:               1_000_000_000,
		IPv6PrefixDailyMaxClaims:  10,
		MaxPendingClaims:          50,
		MaxTipAgeMinutes:          30,
		WorkerPollIntervalSeconds: 15,
		WorkerLeaseSeconds:        60,
		TrustedProxyHeader:        "CF-Connecting-IP",
		TrustedProxyCIDRs: []netip.Prefix{
			netip.MustParsePrefix("127.0.0.1/32"),
			netip.MustParsePrefix("::1/128"),
		},
		IPHMACKey:             bytes.Repeat([]byte{0x44}, 32),
		TurnstileDisabled:     true,
		MockInitialBalanceZat: 1_000_000_000,
		MockReadyNotes:        10,
		MockChainHeight:       3_000_000,
		MockTipAgeSeconds:     5,
	}
}

func doChallengerReq(t *testing.T, h http.Handler, method, target, remoteAddr string, cfIPs []string, body any, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	var r io.Reader
	if body != nil {
		switch v := body.(type) {
		case string:
			r = strings.NewReader(v)
		case []byte:
			r = bytes.NewReader(v)
		default:
			raw, err := json.Marshal(v)
			if err != nil {
				t.Fatal(err)
			}
			r = bytes.NewReader(raw)
		}
	}
	req := httptest.NewRequest(method, target, r)
	req.RemoteAddr = remoteAddr
	for _, ip := range cfIPs {
		req.Header.Add("CF-Connecting-IP", ip)
	}
	if body != nil && (headers == nil || headers["Content-Type"] == "") {
		if _, hasCT := headers["Content-Type"]; !hasCT {
			req.Header.Set("Content-Type", "application/json")
		}
	}
	for k, v := range headers {
		if v == "" {
			req.Header.Del(k)
		} else {
			req.Header.Set(k, v)
		}
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func decodeErrCode(t *testing.T, rec *httptest.ResponseRecorder) (string, int64) {
	t.Helper()
	var env struct {
		Error struct {
			Code              string `json:"code"`
			Message           string `json:"message"`
			RetryAfterSeconds int64  `json:"retryAfterSeconds"`
		} `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatalf("unmarshal error envelope (status %d, body %q): %v", rec.Code, rec.Body.String(), err)
	}
	return env.Error.Code, env.Error.RetryAfterSeconds
}

func TestChallenger_CSPStaticAssetsAndPathTraversal(t *testing.T) {
	for _, algo := range []string{config.PoWAlgorithmSHA256, config.PoWAlgorithmArgon2id} {
		t.Run(algo, func(t *testing.T) {
			cfg := challengerTestConfig(t, true, algo)
			store, err := storage.OpenSQLite(context.Background(), cfg.DBPath)
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()

			h := api.NewPublicHandler(api.ServerDependencies{
				Config: cfg,
				Queue:  store,
			})

			// Discover real built /assets/*.js filenames from GET /
			indexRec := doChallengerReq(t, h, http.MethodGet, "/", "127.0.0.1:1000", nil, nil, nil)
			if indexRec.Code != http.StatusOK {
				t.Fatalf("GET /: %d", indexRec.Code)
			}
			assetMatches := regexp.MustCompile(`/assets/[A-Za-z0-9._-]+\.(js|css)`).FindAllString(indexRec.Body.String(), -1)
			if len(assetMatches) == 0 {
				t.Fatalf("no /assets/* references found in index.html: %s", indexRec.Body.String())
			}

			targets := append([]string{"/argon2id.wasm", "/wasm_exec.js"}, assetMatches...)
			for _, p := range targets {
				rec := doChallengerReq(t, h, http.MethodGet, p, "127.0.0.1:1000", nil, nil, nil)
				if rec.Code != http.StatusOK {
					t.Fatalf("GET %s: got %d", p, rec.Code)
				}
				csp := rec.Header().Get("Content-Security-Policy")
				if !strings.Contains(csp, "worker-src 'self'") {
					t.Fatalf("%s missing worker-src 'self': %q", p, csp)
				}
				if strings.Contains(csp, "blob:") {
					t.Fatalf("%s CSP must not allow blob:: %q", p, csp)
				}
				hasWasmUnsafe := strings.Contains(csp, "'wasm-unsafe-eval'")
				wantWasmUnsafe := algo == config.PoWAlgorithmArgon2id
				if hasWasmUnsafe != wantWasmUnsafe {
					t.Fatalf("%s algo=%s wasm-unsafe-eval=%v, want %v (csp=%q)", p, algo, hasWasmUnsafe, wantWasmUnsafe, csp)
				}
			}

			// Path traversal & missing assets must never leak host filesystem or fall back to index.html for asset extensions.
			for _, bad := range []string{"/assets/../../etc/passwd", "/assets/../argon2id.wasm.missing.js", "/../go.mod"} {
				rec := doChallengerReq(t, h, http.MethodGet, bad, "127.0.0.1:1000", nil, nil, nil)
				if strings.Contains(rec.Body.String(), "module github.com") || strings.Contains(rec.Body.String(), "root:x:") {
					t.Fatalf("path traversal leaked file on %s", bad)
				}
				if strings.HasSuffix(bad, ".js") && rec.Code != http.StatusNotFound {
					t.Fatalf("expected 404 for missing asset %s, got %d", bad, rec.Code)
				}
			}
		})
	}
}

func TestChallenger_ProxySpoofingMappedIPv6AndBodyGuards(t *testing.T) {
	cfg := challengerTestConfig(t, false, config.PoWAlgorithmSHA256)
	store, err := storage.OpenSQLite(context.Background(), cfg.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	now := int64(1_700_000_000)
	h := api.NewPublicHandler(api.ServerDependencies{
		Config: cfg,
		Queue:  store,
		Wallet: wallet.NewMockWallet(cfg),
		Clock:  func() int64 { return now },
	})

	// 1. Untrusted RemoteAddr with spoofed CF-Connecting-IP -> 403 proxy_untrusted.
	rec := doChallengerReq(t, h, http.MethodGet, "/api/stats", "198.51.100.5:443", []string{"203.0.113.50"}, nil, nil)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("untrusted proxy: got %d, want 403", rec.Code)
	}
	if code, _ := decodeErrCode(t, rec); code != "proxy_untrusted" {
		t.Fatalf("got %q, want proxy_untrusted", code)
	}

	// 2. Repeated CF-Connecting-IP headers -> 400 invalid_client_ip.
	rec = doChallengerReq(t, h, http.MethodGet, "/api/stats", "127.0.0.1:443", []string{"203.0.113.50", "203.0.113.51"}, nil, nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("repeated header: got %d, want 400", rec.Code)
	}
	if code, _ := decodeErrCode(t, rec); code != "invalid_client_ip" {
		t.Fatalf("got %q, want invalid_client_ip", code)
	}

	// 3. IPv4-mapped IPv6 ::ffff:203.0.113.50 MUST share cooldown with 203.0.113.50 (no cooldown bypass!).
	rec = doChallengerReq(t, h, http.MethodPost, "/api/claim", "127.0.0.1:443", []string{"203.0.113.50"},
		map[string]string{"address": makeTMAddr(1)}, nil)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("initial IPv4 claim: got %d (%s)", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "203.0.113.50") {
		t.Fatalf("raw IP leaked in response: %s", rec.Body.String())
	}

	rec = doChallengerReq(t, h, http.MethodPost, "/api/claim", "[::1]:443", []string{"::ffff:203.0.113.50"},
		map[string]string{"address": makeTMAddr(2)}, nil)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("IPv4-mapped IPv6 cooldown bypass succeeded! got %d (%s), want 429", rec.Code, rec.Body.String())
	}
	if code, _ := decodeErrCode(t, rec); code != "cooldown_active" {
		t.Fatalf("got %q, want cooldown_active", code)
	}

	// 4. Missing Content-Type -> 415; unknown JSON field -> 400; 4097-byte body -> 413; exact 4096-byte body -> NOT 413.
	rec = doChallengerReq(t, h, http.MethodPost, "/api/claim", "127.0.0.1:443", []string{"203.0.113.52"},
		`{"address":"`+makeTMAddr(3)+`"}`, map[string]string{"Content-Type": ""})
	if rec.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("missing Content-Type: got %d, want 415", rec.Code)
	}

	rec = doChallengerReq(t, h, http.MethodPost, "/api/claim", "127.0.0.1:443", []string{"203.0.113.52"},
		`{"address":"`+makeTMAddr(3)+`","unknownField":123}`, nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("unknown field: got %d, want 400", rec.Code)
	}

	pad4096 := `{"address":"` + makeTMAddr(3) + `"` + strings.Repeat(" ", 4096-len(`{"address":"`+makeTMAddr(3)+`"}`)) + `}`
	if len(pad4096) != 4096 {
		t.Fatalf("expected 4096 bytes, got %d", len(pad4096))
	}
	rec = doChallengerReq(t, h, http.MethodPost, "/api/claim", "127.0.0.1:443", []string{"203.0.113.53"}, pad4096, nil)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("exact 4096-byte body: got %d (%s), want 202", rec.Code, rec.Body.String())
	}

	pad4097 := `{"address":"` + makeTMAddr(4) + `"` + strings.Repeat(" ", 4097-len(`{"address":"`+makeTMAddr(4)+`"}`)) + `}`
	rec = doChallengerReq(t, h, http.MethodPost, "/api/claim", "127.0.0.1:443", []string{"203.0.113.54"}, pad4097, nil)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("4097-byte body: got %d, want 413", rec.Code)
	}
}

func TestChallenger_PoWAbuseGraceAndArgon2idWASMNodeEndToEnd(t *testing.T) {
	// 1. Verify work < 2 rejection in PoW engine
	for _, w := range []uint64{0, 1} {
		if _, err := pow.TargetForWork(w); !errors.Is(err, pow.ErrInvalidWork) {
			t.Fatalf("TargetForWork(%d): got %v, want ErrInvalidWork", w, err)
		}
		if _, err := pow.VerifyShare(pow.AlgoSHA256, strings.Repeat("00", 32), 0, w); !errors.Is(err, pow.ErrInvalidWork) {
			t.Fatalf("VerifyShare(%d): got %v, want ErrInvalidWork", w, err)
		}
	}

	// 2. HTTP PoW abuse: nonce overflow, uppercase/bad challengeHex, share after expires_at, claim during vs after grace.
	cfg := challengerTestConfig(t, true, config.PoWAlgorithmSHA256)
	cfg.MinPayoutZat = 125_000
	cfg.SessionTTLSeconds = 60
	cfg.SessionClaimGraceSeconds = 30
	store, err := storage.OpenSQLite(context.Background(), cfg.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	now := int64(1_700_000_000)
	h := api.NewPublicHandler(api.ServerDependencies{
		Config: cfg,
		Queue:  store,
		Wallet: wallet.NewMockWallet(cfg),
		Clock:  func() int64 { return now },
	})

	startRec := doChallengerReq(t, h, http.MethodPost, "/api/session/start", "127.0.0.1:443", []string{"203.0.113.60"},
		map[string]string{"address": makeTMAddr(10)}, nil)
	if startRec.Code != http.StatusCreated {
		t.Fatalf("start session: %d (%s)", startRec.Code, startRec.Body.String())
	}
	var start api.SessionStartResponse
	_ = json.Unmarshal(startRec.Body.Bytes(), &start)

	// Nonce overflow / negative / non-digit -> 400 invalid_nonce (use distinct IPs to avoid ipPostLimiter burst=10)
	for i, badNonce := range []string{"18446744073709551616", "-1", "+1", "1_000", "", "0 "} {
		ip := fmt.Sprintf("203.0.114.%d", i+1)
		rec := doChallengerReq(t, h, http.MethodPost, "/api/session/"+start.SessionID+"/share", "127.0.0.1:443",
			[]string{ip}, map[string]string{"challengeHex": start.ChallengeHex, "nonce": badNonce},
			map[string]string{"X-Session-Token": start.SessionToken})
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("badNonce=%q: got %d, want 400", badNonce, rec.Code)
		}
		if code, _ := decodeErrCode(t, rec); code != "invalid_nonce" {
			t.Fatalf("badNonce=%q: got code %q, want invalid_nonce", badNonce, code)
		}
	}

	// Uppercase / wrong-length challengeHex -> 400 invalid_challenge
	for i, badCh := range []string{strings.ToUpper(start.ChallengeHex), start.ChallengeHex[:62], start.ChallengeHex + "00"} {
		ip := fmt.Sprintf("203.0.114.%d", i+20)
		rec := doChallengerReq(t, h, http.MethodPost, "/api/session/"+start.SessionID+"/share", "127.0.0.1:443",
			[]string{ip}, map[string]string{"challengeHex": badCh, "nonce": "0"},
			map[string]string{"X-Session-Token": start.SessionToken})
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("badCh=%q: got %d, want 400", badCh, rec.Code)
		}
		if code, _ := decodeErrCode(t, rec); code != "invalid_challenge" {
			t.Fatalf("badCh=%q: got code %q, want invalid_challenge", badCh, code)
		}
	}

	// Solve 1 valid share
	var nonce1 string
	for n := uint64(0); n < 10000; n++ {
		if ok, _ := pow.VerifyShare(start.PoWAlgorithm, start.ChallengeHex, n, start.Work); ok {
			nonce1 = strconv.FormatUint(n, 10)
			break
		}
	}
	rec := doChallengerReq(t, h, http.MethodPost, "/api/session/"+start.SessionID+"/share", "127.0.0.1:443",
		[]string{"203.0.113.60"}, map[string]string{"challengeHex": start.ChallengeHex, "nonce": nonce1},
		map[string]string{"X-Session-Token": start.SessionToken})
	if rec.Code != http.StatusOK {
		t.Fatalf("submit share 1: %d (%s)", rec.Code, rec.Body.String())
	}
	var sh1 api.ShareSubmitResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &sh1)

	// Start a second session (on another IP/addr) to test exact expiry vs grace claim boundary:
	// First session's expiresAt is sh1.ExpiresAt (now + 60).
	// Move clock to expiresAt + 1 (inside 30s grace window):
	// - Submitting a share MUST fail with 410 session_expired!
	// Wait: submitting a share past expiresAt lazily marks session as expired!
	// Let's test BOTH:
	//   A) Session A: submit share at expiresAt + 1 -> 410 session_expired.
	//   B) Session B: solve 1 share, advance to expiresAt + grace (30s) -> POST /api/claim MUST SUCCEED (202)!
	//   C) Session C: solve 1 share, advance to expiresAt + grace + 1 -> POST /api/claim MUST FAIL (410 session_expired)!
	now = sh1.ExpiresAt + 1
	rec = doChallengerReq(t, h, http.MethodPost, "/api/session/"+start.SessionID+"/share", "127.0.0.1:443",
		[]string{"203.0.113.60"}, map[string]string{"challengeHex": sh1.NextChallengeHex, "nonce": "0"},
		map[string]string{"X-Session-Token": start.SessionToken})
	if rec.Code != http.StatusGone {
		t.Fatalf("share after expires_at: got %d (%s), want 410", rec.Code, rec.Body.String())
	}

	// Session B: claim at exact boundary expiresAt + grace
	recB := doChallengerReq(t, h, http.MethodPost, "/api/session/start", "127.0.0.1:443", []string{"203.0.113.61"},
		map[string]string{"address": makeTMAddr(11)}, nil)
	if recB.Code != http.StatusCreated {
		t.Fatalf("start B: %d", recB.Code)
	}
	var sessB api.SessionStartResponse
	_ = json.Unmarshal(recB.Body.Bytes(), &sessB)
	var nonceB string
	for n := uint64(0); n < 10000; n++ {
		if ok, _ := pow.VerifyShare(sessB.PoWAlgorithm, sessB.ChallengeHex, n, sessB.Work); ok {
			nonceB = strconv.FormatUint(n, 10)
			break
		}
	}
	recBShare := doChallengerReq(t, h, http.MethodPost, "/api/session/"+sessB.SessionID+"/share", "127.0.0.1:443",
		[]string{"203.0.113.61"}, map[string]string{"challengeHex": sessB.ChallengeHex, "nonce": nonceB},
		map[string]string{"X-Session-Token": sessB.SessionToken})
	if recBShare.Code != http.StatusOK {
		t.Fatalf("share B: %d", recBShare.Code)
	}
	var shB api.ShareSubmitResponse
	_ = json.Unmarshal(recBShare.Body.Bytes(), &shB)

	now = shB.ExpiresAt + cfg.SessionClaimGraceSeconds // exact grace boundary
	recBClaim := doChallengerReq(t, h, http.MethodPost, "/api/claim", "127.0.0.1:443",
		[]string{"203.0.113.61"}, map[string]string{"sessionId": sessB.SessionID},
		map[string]string{"X-Session-Token": sessB.SessionToken})
	if recBClaim.Code != http.StatusAccepted {
		t.Fatalf("claim during grace boundary: got %d (%s), want 202", recBClaim.Code, recBClaim.Body.String())
	}

	// Session C: claim 1 second AFTER grace -> 410 session_expired
	recC := doChallengerReq(t, h, http.MethodPost, "/api/session/start", "127.0.0.1:443", []string{"203.0.113.62"},
		map[string]string{"address": makeTMAddr(12)}, nil)
	var sessC api.SessionStartResponse
	_ = json.Unmarshal(recC.Body.Bytes(), &sessC)
	now = sessC.ExpiresAt + cfg.SessionClaimGraceSeconds + 1
	recCClaim := doChallengerReq(t, h, http.MethodPost, "/api/claim", "127.0.0.1:443",
		[]string{"203.0.113.62"}, map[string]string{"sessionId": sessC.SessionID},
		map[string]string{"X-Session-Token": sessC.SessionToken})
	if recCClaim.Code != http.StatusGone {
		t.Fatalf("claim after grace: got %d (%s), want 410", recCClaim.Code, recCClaim.Body.String())
	}

	// 3. End-to-end argon2id-v1 share submission solved by Node.js WASM!
	nodePath, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not found; skipping argon2id-v1 Node WASM E2E probe")
	}
	wasmExecPath := filepath.Join("..", "web", "public", "wasm_exec.js")
	wasmPath := filepath.Join("..", "web", "public", "argon2id.wasm")
	if _, err := os.Stat(wasmExecPath); err != nil {
		t.Fatalf("missing wasm_exec.js: %v", err)
	}
	if _, err := os.Stat(wasmPath); err != nil {
		t.Fatalf("missing argon2id.wasm: %v", err)
	}

	cfgA := challengerTestConfig(t, true, config.PoWAlgorithmArgon2id)
	cfgA.MinPayoutZat = 125_000
	storeA, err := storage.OpenSQLite(context.Background(), cfgA.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer storeA.Close()

	hA := api.NewPublicHandler(api.ServerDependencies{
		Config: cfgA,
		Queue:  storeA,
		Wallet: wallet.NewMockWallet(cfgA),
		Clock:  func() int64 { return now },
	})

	startARec := doChallengerReq(t, hA, http.MethodPost, "/api/session/start", "127.0.0.1:443", []string{"203.0.113.70"},
		map[string]string{"address": makeTMAddr(20)}, nil)
	if startARec.Code != http.StatusCreated {
		t.Fatalf("argon2id start: %d (%s)", startARec.Code, startARec.Body.String())
	}
	var sessA api.SessionStartResponse
	_ = json.Unmarshal(startARec.Body.Bytes(), &sessA)

	solverPath := filepath.Join(t.TempDir(), "solve_argon2.mjs")
	solverCode := `
import fs from 'fs';
import { pathToFileURL } from 'url';

const [wasmExecPath, wasmPath, challengeHex, workStr] = process.argv.slice(2);
await import(pathToFileURL(wasmExecPath).href);

const go = new globalThis.Go();
const wasmBytes = fs.readFileSync(wasmPath);
const { instance } = await WebAssembly.instantiate(wasmBytes, go.importObject);
void go.run(instance);

for (let i = 0; i < 100 && typeof globalThis.__tazArgon2idHash !== 'function'; i++) {
  await new Promise((r) => setTimeout(r, 10));
}
if (typeof globalThis.__tazArgon2idHash !== 'function') {
  throw new Error('WASM did not export __tazArgon2idHash');
}

const work = BigInt(workStr);
const target = (1n << 256n) / work;
const targetBytes = new Uint8Array(32);
let rem = target;
for (let i = 31; i >= 0; i--) {
  targetBytes[i] = Number(rem & 0xffn);
  rem >>= 8n;
}

const challenge = Uint8Array.from(Buffer.from(challengeHex, 'hex'));
const nonceBuf = new Uint8Array(8);
const dv = new DataView(nonceBuf.buffer);

function meets(hash, tgt) {
  for (let i = 0; i < 32; i++) {
    if (hash[i] < tgt[i]) return true;
    if (hash[i] > tgt[i]) return false;
  }
  return false;
}

for (let n = 0n; n < 1000n; n++) {
  dv.setBigUint64(0, n, false);
  const digest = globalThis.__tazArgon2idHash(challenge, nonceBuf);
  if (meets(digest, targetBytes)) {
    console.log(n.toString(10));
    process.exit(0);
  }
}
throw new Error('failed to find nonce');
`
	if err := os.WriteFile(solverPath, []byte(solverCode), 0o600); err != nil {
		t.Fatal(err)
	}
	solveOut, err := exec.Command(nodePath, solverPath, wasmExecPath, wasmPath, sessA.ChallengeHex, strconv.FormatUint(sessA.Work, 10)).CombinedOutput()
	if err != nil {
		t.Fatalf("node argon2id solver failed: %v\n%s", err, solveOut)
	}
	solvedNonce := strings.TrimSpace(string(solveOut))

	shareARec := doChallengerReq(t, hA, http.MethodPost, "/api/session/"+sessA.SessionID+"/share", "127.0.0.1:443",
		[]string{"203.0.113.70"}, map[string]string{"challengeHex": sessA.ChallengeHex, "nonce": solvedNonce},
		map[string]string{"X-Session-Token": sessA.SessionToken})
	if shareARec.Code != http.StatusOK {
		t.Fatalf("argon2id share submit failed: got %d (%s)", shareARec.Code, shareARec.Body.String())
	}

	claimARec := doChallengerReq(t, hA, http.MethodPost, "/api/claim", "127.0.0.1:443",
		[]string{"203.0.113.70"}, map[string]string{"sessionId": sessA.SessionID},
		map[string]string{"X-Session-Token": sessA.SessionToken})
	if claimARec.Code != http.StatusAccepted {
		t.Fatalf("argon2id claim failed: got %d (%s)", claimARec.Code, claimARec.Body.String())
	}
}

func TestChallenger_PoWCooldownPreservationAndCrossIPConflict(t *testing.T) {
	cfg := challengerTestConfig(t, true, config.PoWAlgorithmSHA256)
	cfg.MinPayoutZat = 250_000
	cfg.MaxClaimZat = 500_000
	cfg.ShareRewardZat = 125_000
	cfg.MinMaxClaimSeconds = 100
	cfg.DailyCapZat = 600_000 // Enough for 1 full claim or 1 cap blocker + recovery
	store, err := storage.OpenSQLite(context.Background(), cfg.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	now := int64(1_700_000_000)
	h := api.NewPublicHandler(api.ServerDependencies{
		Config: cfg,
		Queue:  store,
		Wallet: wallet.NewMockWallet(cfg),
		Clock:  func() int64 { return now },
	})

	solve := func(ch string, work uint64) string {
		for n := uint64(0); n < 10000; n++ {
			if ok, _ := pow.VerifyShare(config.PoWAlgorithmSHA256, ch, n, work); ok {
				return strconv.FormatUint(n, 10)
			}
		}
		t.Fatal("failed to solve")
		return ""
	}

	// Start Session 1 on IP1
	rec := doChallengerReq(t, h, http.MethodPost, "/api/session/start", "127.0.0.1:443",
		[]string{"203.0.113.90"}, map[string]string{"address": makeTMAddr(40)}, nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("start S1: %d (%s)", rec.Code, rec.Body.String())
	}
	var s1 api.SessionStartResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &s1)

	ch, work := s1.ChallengeHex, s1.Work
	for i := 0; i < 2; i++ {
		sr := doChallengerReq(t, h, http.MethodPost, "/api/session/"+s1.SessionID+"/share", "127.0.0.1:443",
			[]string{"203.0.113.90"}, map[string]string{"challengeHex": ch, "nonce": solve(ch, work)},
			map[string]string{"X-Session-Token": s1.SessionToken})
		if sr.Code != http.StatusOK {
			t.Fatalf("share %d: %d (%s)", i, sr.Code, sr.Body.String())
		}
		var sResp api.ShareSubmitResponse
		_ = json.Unmarshal(sr.Body.Bytes(), &sResp)
		ch, work = sResp.NextChallengeHex, sResp.NextWork
	}

	// 1. At elapsed=0, time floor clamps below MinPayoutZat -> 429 time_floor_active, does NOT burn cooldown.
	rec = doChallengerReq(t, h, http.MethodPost, "/api/claim", "127.0.0.1:443",
		[]string{"203.0.113.90"}, map[string]string{"sessionId": s1.SessionID},
		map[string]string{"X-Session-Token": s1.SessionToken})
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("time_floor_active: got %d, want 429", rec.Code)
	}
	if code, retry := decodeErrCode(t, rec); code != "time_floor_active" || retry <= 0 {
		t.Fatalf("got code=%q retry=%d", code, retry)
	}

	// Advance 60s past time floor -> timeAllowed = 300_000 >= 250_000.
	now += 60

	// 2. Start Session 2 on IP2; verify IP2 cannot claim S1 (409 session_conflict).
	rec = doChallengerReq(t, h, http.MethodPost, "/api/session/start", "127.0.0.1:443",
		[]string{"203.0.113.91"}, map[string]string{"address": makeTMAddr(41)}, nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("start S2: %d", rec.Code)
	}
	rec = doChallengerReq(t, h, http.MethodPost, "/api/claim", "127.0.0.1:443",
		[]string{"203.0.113.91"}, map[string]string{"sessionId": s1.SessionID},
		map[string]string{"X-Session-Token": s1.SessionToken})
	if rec.Code != http.StatusConflict {
		t.Fatalf("cross-IP conflict: got %d, want 409", rec.Code)
	}
	if code, _ := decodeErrCode(t, rec); code != "session_conflict" {
		t.Fatalf("got %q, want session_conflict", code)
	}

	// 3. Consume daily cap so remaining (200_000) < MinPayoutZat (250_000) -> 429 cap_exhausted without burning cooldown.
	if _, err := store.EnqueueDirectClaim(context.Background(), storage.DirectClaimParams{
		ID:               "cap-blocker",
		Address:          makeTMAddr(42),
		ReceiverType:     "p2pkh",
		ReceiverKey:      "rk-blocker",
		ClaimIPKey:       "ip-blocker",
		AmountZat:        400_000,
		CooldownSeconds:  86400,
		DailyCapZat:      cfg.DailyCapZat,
		MaxPendingClaims: 50,
		Now:              now - 86390, // expires from 24h window in 10s
	}); err != nil {
		t.Fatal(err)
	}

	rec = doChallengerReq(t, h, http.MethodPost, "/api/claim", "127.0.0.1:443",
		[]string{"203.0.113.90"}, map[string]string{"sessionId": s1.SessionID},
		map[string]string{"X-Session-Token": s1.SessionToken})
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("cap_exhausted: got %d (%s), want 429", rec.Code, rec.Body.String())
	}
	if code, _ := decodeErrCode(t, rec); code != "cap_exhausted" {
		t.Fatalf("got %q, want cap_exhausted", code)
	}

	// 4. Advance 20s so cap-blocker falls outside 86400s rolling window; S1 claim now succeeds (cooldown was preserved!).
	now += 20
	rec = doChallengerReq(t, h, http.MethodPost, "/api/claim", "127.0.0.1:443",
		[]string{"203.0.113.90"}, map[string]string{"sessionId": s1.SessionID},
		map[string]string{"X-Session-Token": s1.SessionToken})
	if rec.Code != http.StatusAccepted {
		t.Fatalf("claim after cap window cleared: got %d (%s), want 202", rec.Code, rec.Body.String())
	}
}

func TestChallenger_SQLiteContentionAndM3LeaseFencingRace(t *testing.T) {
	cfg := challengerTestConfig(t, false, config.PoWAlgorithmSHA256)
	store, err := storage.OpenSQLite(context.Background(), cfg.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	now := int64(1_700_000_000)
	const token = "challenger-internal-secret-token-32-chars!!"
	ih := api.NewInternalHandler(store, token, func() int64 { return now })
	srv := httptest.NewServer(ih)
	defer srv.Close()

	// Concurrent writers (enqueueing claims) + concurrent RO readers (stats) under WAL contention.
	var wg sync.WaitGroup
	errCh := make(chan error, 32)
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			_, err := store.EnqueueDirectClaim(context.Background(), storage.DirectClaimParams{
				Address:            makeTMAddr(byte(30 + idx)),
				ReceiverType:       "p2pkh",
				ReceiverKey:        fmt.Sprintf("rk-conc-%d", idx),
				ClaimIPKey:         fmt.Sprintf("ip-conc-%d", idx),
				AmountZat:          10_000_000,
				CooldownSeconds:    86400,
				DailyCapZat:        1_000_000_000,
				IPv6PrefixDailyMax: 10,
				MaxPendingClaims:   50,
				Now:                now + int64(idx),
			})
			if err != nil {
				errCh <- fmt.Errorf("enqueue %d: %w", idx, err)
			}
		}(i)
	}
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 10; j++ {
				if _, err := store.GetStatsSnapshot(context.Background(), now, cfg.DailyCapZat); err != nil {
					errCh <- fmt.Errorf("GetStatsSnapshot: %w", err)
					return
				}
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}

	// Race 5 concurrent remote workers trying to acquire the single sending slot.
	type acqRes struct {
		worker string
		claim  *storage.Claim
		err    error
	}
	results := make(chan acqRes, 5)
	var startWG sync.WaitGroup
	gate := make(chan struct{})
	for i := 0; i < 5; i++ {
		startWG.Add(1)
		go func(idx int) {
			defer startWG.Done()
			wName := fmt.Sprintf("worker-%d", idx)
			rq, err := storage.NewRemoteClaimQueue(srv.URL, token, srv.Client())
			if err != nil {
				results <- acqRes{worker: wName, err: err}
				return
			}
			<-gate
			c, err := rq.AcquireNextClaim(context.Background(), wName, 30, now+100)
			results <- acqRes{worker: wName, claim: c, err: err}
		}(i)
	}
	close(gate)
	startWG.Wait()
	close(results)

	var winner *storage.Claim
	activeSendingErrs := 0
	for r := range results {
		if r.err == nil && r.claim != nil {
			if winner != nil {
				t.Fatalf("multiple workers acquired sending lease concurrently! %+v and %+v", winner, r.claim)
			}
			winner = r.claim
		} else if errors.Is(r.err, storage.ErrActiveSending) {
			activeSendingErrs++
		} else {
			t.Fatalf("unexpected acquire error from %s: %v", r.worker, r.err)
		}
	}
	if winner == nil || activeSendingErrs != 4 {
		t.Fatalf("expected 1 winner and 4 ErrActiveSending, got winner=%v activeSending=%d", winner, activeSendingErrs)
	}
}

func TestChallenger_CompiledBinaryLiveBackupAndNoRawIPLogging(t *testing.T) {
	tmpDir := t.TempDir()
	binPath := filepath.Join(tmpDir, "faucet")
	buildCmd := exec.Command("go", "build", "-o", binPath, "../cmd/faucet")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("build faucet binary failed: %v\n%s", err, out)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	listenAddr := ln.Addr().String()
	_ = ln.Close()

	dbPath := filepath.Join(tmpDir, "live.db")
	env := append(os.Environ(),
		"APP_MODE=all",
		"LISTEN_ADDR="+listenAddr,
		"DB_PATH="+dbPath,
		"WALLET_DRIVER=mock",
		"MOCK_SEND_DELAY_MS=5",
		"POW_ENABLED=false",
		"TURNSTILE_DISABLED=true",
		"TRUSTED_PROXY_HEADER=CF-Connecting-IP",
		"TRUSTED_PROXY_CIDRS=127.0.0.1/32",
		"IP_HMAC_KEY="+strings.Repeat("ef", 32),
		"WORKER_POLL_INTERVAL_SECONDS=1",
	)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var logBuf bytes.Buffer
	var logMu sync.Mutex
	cmd := exec.CommandContext(ctx, binPath, "--mode=all")
	cmd.Env = env
	cmd.Stdout = &syncWriter{mu: &logMu, buf: &logBuf}
	cmd.Stderr = &syncWriter{mu: &logMu, buf: &logBuf}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start faucet binary: %v", err)
	}
	defer func() {
		cancel()
		_ = cmd.Wait()
	}()

	// Wait for /readyz
	client := &http.Client{Timeout: 2 * time.Second}
	deadline := time.Now().Add(10 * time.Second)
	ready := false
	for time.Now().Before(deadline) {
		resp, err := client.Get("http://" + listenAddr + "/readyz")
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				ready = true
				break
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !ready {
		logMu.Lock()
		logs := logBuf.String()
		logMu.Unlock()
		t.Fatalf("faucet binary did not become ready; logs:\n%s", logs)
	}

	const probeClientIP = "198.51.100.244"
	body, _ := json.Marshal(map[string]string{"address": makeTMAddr(88)})
	req, _ := http.NewRequest(http.MethodPost, "http://"+listenAddr+"/api/claim", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("CF-Connecting-IP", probeClientIP)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	respBytes, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("POST /api/claim status=%d body=%s", resp.StatusCode, string(respBytes))
	}

	// Run `faucet backup` while server is live and under WAL activity!
	snapPath := filepath.Join(tmpDir, "live-backup.db")
	backupCmd := exec.Command(binPath, "backup", "--out", snapPath)
	backupCmd.Env = append(os.Environ(), "DB_PATH="+dbPath)
	if out, err := backupCmd.CombinedOutput(); err != nil {
		t.Fatalf("live faucet backup failed: %v\n%s", err, out)
	}

	snapStore, err := storage.OpenSQLite(context.Background(), snapPath)
	if err != nil {
		t.Fatalf("OpenSQLite(live-backup.db): %v", err)
	}
	claims, err := snapStore.ListClaims(context.Background(), "all", 10)
	_ = snapStore.Close()
	if err != nil || len(claims) != 1 {
		t.Fatalf("expected 1 claim in live backup snapshot, got %d (err=%v)", len(claims), err)
	}

	// Verify raw client IP NEVER appeared in server logs or HTTP response.
	if strings.Contains(string(respBytes), probeClientIP) {
		t.Fatalf("raw client IP %s leaked in HTTP response", probeClientIP)
	}
	logMu.Lock()
	logs := logBuf.String()
	logMu.Unlock()
	if strings.Contains(logs, probeClientIP) {
		t.Fatalf("raw client IP %s leaked in server logs:\n%s", probeClientIP, logs)
	}
}

type syncWriter struct {
	mu  *sync.Mutex
	buf *bytes.Buffer
}

func (s *syncWriter) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.Write(p)
}
