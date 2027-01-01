package zcash

import (
	"encoding/binary"
	"fmt"
)

const (
	F4JumbleMinLen = 48
	F4JumbleMaxLen = 4194368 // 65537 * 64
	f4JumbleMaxH   = 64
)

var blake2bIV = [8]uint64{
	0x6a09e667f3bcc908, 0xbb67ae8584caa73b,
	0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
	0x510e527fade682d1, 0x9b05688c2b3e6c1f,
	0x1f83d9abfb41bd6b, 0x5be0cd19137e2179,
}

var blake2bSigma = [12][16]uint8{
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

func rotr64(v uint64, n uint) uint64 {
	return (v >> n) | (v << (64 - n))
}

func blake2bG(v *[16]uint64, a, b, c, d int, x, y uint64) {
	v[a] = v[a] + v[b] + x
	v[d] = rotr64(v[d]^v[a], 32)
	v[c] = v[c] + v[d]
	v[b] = rotr64(v[b]^v[c], 24)
	v[a] = v[a] + v[b] + y
	v[d] = rotr64(v[d]^v[a], 16)
	v[c] = v[c] + v[d]
	v[b] = rotr64(v[b]^v[c], 63)
}

func blake2bCompress(h *[8]uint64, block *[128]byte, tLow, tHigh uint64, last bool) {
	var m [16]uint64
	for i := 0; i < 16; i++ {
		m[i] = binary.LittleEndian.Uint64(block[i*8 : i*8+8])
	}

	var v [16]uint64
	copy(v[:8], h[:])
	copy(v[8:], blake2bIV[:])
	v[12] ^= tLow
	v[13] ^= tHigh
	if last {
		v[14] = ^v[14]
	}

	for r := 0; r < 12; r++ {
		s := &blake2bSigma[r]
		blake2bG(&v, 0, 4, 8, 12, m[s[0]], m[s[1]])
		blake2bG(&v, 1, 5, 9, 13, m[s[2]], m[s[3]])
		blake2bG(&v, 2, 6, 10, 14, m[s[4]], m[s[5]])
		blake2bG(&v, 3, 7, 11, 15, m[s[6]], m[s[7]])
		blake2bG(&v, 0, 5, 10, 15, m[s[8]], m[s[9]])
		blake2bG(&v, 1, 6, 11, 12, m[s[10]], m[s[11]])
		blake2bG(&v, 2, 7, 8, 13, m[s[12]], m[s[13]])
		blake2bG(&v, 3, 4, 9, 14, m[s[14]], m[s[15]])
	}

	for i := 0; i < 8; i++ {
		h[i] ^= v[i] ^ v[i+8]
	}
}

// blake2bPersonalized computes RFC 7693 BLAKE2b with the given digest size (1..64)
// and 16-byte personalization parameter.
func blake2bPersonalized(digestSize int, person [16]byte, data []byte) ([]byte, error) {
	if digestSize < 1 || digestSize > 64 {
		return nil, fmt.Errorf("invalid blake2b digest size %d", digestSize)
	}

	h := blake2bIV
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
		blake2bCompress(&h, &block, tLow, tHigh, false)
	}

	block = [128]byte{}
	copy(block[:], data)
	inc := uint64(len(data))
	tLow += inc
	if tLow < inc {
		tHigh++
	}
	blake2bCompress(&h, &block, tLow, tHigh, true)

	var out [64]byte
	for i := 0; i < 8; i++ {
		binary.LittleEndian.PutUint64(out[i*8:i*8+8], h[i])
	}
	ret := make([]byte, digestSize)
	copy(ret, out[:digestSize])
	return ret, nil
}

func f4JumbleH(i uint8, lL int, u []byte) ([]byte, error) {
	var person [16]byte
	copy(person[:13], "UA_F4Jumble_H")
	person[13] = i
	person[14] = 0
	person[15] = 0
	return blake2bPersonalized(lL, person, u)
}

func f4JumbleG(i uint8, lR int, u []byte) ([]byte, error) {
	blocks := (lR + f4JumbleMaxH - 1) / f4JumbleMaxH
	out := make([]byte, 0, blocks*f4JumbleMaxH)
	var person [16]byte
	copy(person[:13], "UA_F4Jumble_G")
	person[13] = i

	for j := 0; j < blocks; j++ {
		binary.LittleEndian.PutUint16(person[14:16], uint16(j))
		chunk, err := blake2bPersonalized(f4JumbleMaxH, person, u)
		if err != nil {
			return nil, err
		}
		out = append(out, chunk...)
	}
	return out[:lR], nil
}

func xorBytes(a, b []byte) []byte {
	out := make([]byte, len(a))
	for i := range a {
		out[i] = a[i] ^ b[i]
	}
	return out
}

// F4Jumble applies the ZIP-316 4-round Feistel permutation.
func F4Jumble(m []byte) ([]byte, error) {
	lM := len(m)
	if lM < F4JumbleMinLen || lM > F4JumbleMaxLen {
		return nil, fmt.Errorf("invalid F4Jumble input length %d", lM)
	}

	lL := lM / 2
	if lL > f4JumbleMaxH {
		lL = f4JumbleMaxH
	}
	lR := lM - lL

	a := m[:lL]
	b := m[lL:]

	g0, err := f4JumbleG(0, lR, a)
	if err != nil {
		return nil, err
	}
	x := xorBytes(b, g0)

	h0, err := f4JumbleH(0, lL, x)
	if err != nil {
		return nil, err
	}
	y := xorBytes(a, h0)

	g1, err := f4JumbleG(1, lR, y)
	if err != nil {
		return nil, err
	}
	d := xorBytes(x, g1)

	h1, err := f4JumbleH(1, lL, d)
	if err != nil {
		return nil, err
	}
	c := xorBytes(y, h1)

	out := make([]byte, lM)
	copy(out[:lL], c)
	copy(out[lL:], d)
	return out, nil
}

// F4JumbleInv applies the inverse ZIP-316 4-round Feistel permutation.
func F4JumbleInv(m []byte) ([]byte, error) {
	lM := len(m)
	if lM < F4JumbleMinLen || lM > F4JumbleMaxLen {
		return nil, fmt.Errorf("invalid F4JumbleInv input length %d", lM)
	}

	lL := lM / 2
	if lL > f4JumbleMaxH {
		lL = f4JumbleMaxH
	}
	lR := lM - lL

	c := m[:lL]
	d := m[lL:]

	h1, err := f4JumbleH(1, lL, d)
	if err != nil {
		return nil, err
	}
	y := xorBytes(c, h1)

	g1, err := f4JumbleG(1, lR, y)
	if err != nil {
		return nil, err
	}
	x := xorBytes(d, g1)

	h0, err := f4JumbleH(0, lL, x)
	if err != nil {
		return nil, err
	}
	a := xorBytes(y, h0)

	g0, err := f4JumbleG(0, lR, a)
	if err != nil {
		return nil, err
	}
	b := xorBytes(x, g0)

	out := make([]byte, lM)
	copy(out[:lL], a)
	copy(out[lL:], b)
	return out, nil
}
