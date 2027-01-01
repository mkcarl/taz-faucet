package zcash

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"math/big"
	"strings"
)

type bech32Encoding int

const (
	encodingBech32  bech32Encoding = 1
	encodingBech32m bech32Encoding = 2
	bech32mConst    uint32         = 0x2bc830a3
	bech32Charset                  = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
	base58Alphabet                 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
)

var (
	bech32Generator = [5]uint32{0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3}
	bech32Rev       [128]int8
	base58Rev       [128]int8
)

func init() {
	for i := range bech32Rev {
		bech32Rev[i] = -1
	}
	for i := 0; i < len(bech32Charset); i++ {
		bech32Rev[bech32Charset[i]] = int8(i)
	}

	for i := range base58Rev {
		base58Rev[i] = -1
	}
	for i := 0; i < len(base58Alphabet); i++ {
		base58Rev[base58Alphabet[i]] = int8(i)
	}
}

func bech32Polymod(values []byte) uint32 {
	chk := uint32(1)
	for _, v := range values {
		top := chk >> 25
		chk = ((chk & 0x1ffffff) << 5) ^ uint32(v)
		for i := 0; i < 5; i++ {
			if (top>>uint(i))&1 == 1 {
				chk ^= bech32Generator[i]
			}
		}
	}
	return chk
}

func bech32HRPExpand(hrp string) []byte {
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

func bech32VerifyChecksum(hrp string, data []byte) (bech32Encoding, bool) {
	vals := make([]byte, 0, len(hrp)*2+1+len(data))
	vals = append(vals, bech32HRPExpand(hrp)...)
	vals = append(vals, data...)
	c := bech32Polymod(vals)
	switch c {
	case 1:
		return encodingBech32, true
	case bech32mConst:
		return encodingBech32m, true
	default:
		return 0, false
	}
}

func bech32CreateChecksum(hrp string, data []byte, enc bech32Encoding) []byte {
	vals := make([]byte, 0, len(hrp)*2+1+len(data)+6)
	vals = append(vals, bech32HRPExpand(hrp)...)
	vals = append(vals, data...)
	vals = append(vals, 0, 0, 0, 0, 0, 0)

	target := uint32(1)
	if enc == encodingBech32m {
		target = bech32mConst
	}
	polymod := bech32Polymod(vals) ^ target
	ret := make([]byte, 6)
	for i := 0; i < 6; i++ {
		ret[i] = byte((polymod >> uint(5*(5-i))) & 31)
	}
	return ret
}

// bech32DecodeStrictLower decodes a strictly lowercase Bech32 or Bech32m string
// without enforcing BIP-173's 90-character limit.
func bech32DecodeStrictLower(s string) (string, []byte, bech32Encoding, error) {
	if s == "" {
		return "", nil, 0, errors.New("empty bech32 string")
	}
	for i := 0; i < len(s); i++ {
		b := s[i]
		if b < 33 || b > 126 {
			return "", nil, 0, errors.New("invalid character in bech32 string")
		}
		if b >= 'A' && b <= 'Z' {
			return "", nil, 0, errors.New("uppercase characters are not allowed in bech32 address")
		}
	}

	pos := strings.LastIndexByte(s, '1')
	if pos < 1 || pos+7 > len(s) {
		return "", nil, 0, errors.New("invalid bech32 separator position")
	}

	hrp := s[:pos]
	dataPart := s[pos+1:]
	data := make([]byte, len(dataPart))
	for i := 0; i < len(dataPart); i++ {
		c := dataPart[i]
		if int(c) >= len(bech32Rev) || bech32Rev[c] < 0 {
			return "", nil, 0, fmt.Errorf("invalid bech32 data character %q", c)
		}
		data[i] = byte(bech32Rev[c])
	}

	enc, ok := bech32VerifyChecksum(hrp, data)
	if !ok {
		return "", nil, 0, errors.New("invalid bech32 checksum")
	}

	return hrp, data[:len(data)-6], enc, nil
}

func bech32Encode(hrp string, data []byte, enc bech32Encoding) (string, error) {
	if hrp == "" {
		return "", errors.New("empty hrp")
	}
	for i := 0; i < len(hrp); i++ {
		if hrp[i] < 33 || hrp[i] > 126 || (hrp[i] >= 'A' && hrp[i] <= 'Z') {
			return "", errors.New("invalid hrp")
		}
	}
	for _, d := range data {
		if d > 31 {
			return "", errors.New("bech32 data value out of range")
		}
	}
	checksum := bech32CreateChecksum(hrp, data, enc)
	var b strings.Builder
	b.Grow(len(hrp) + 1 + len(data) + 6)
	b.WriteString(hrp)
	b.WriteByte('1')
	for _, d := range data {
		b.WriteByte(bech32Charset[d])
	}
	for _, c := range checksum {
		b.WriteByte(bech32Charset[c])
	}
	return b.String(), nil
}

func convertBits(data []byte, fromBits, toBits uint, pad bool) ([]byte, error) {
	if fromBits == 0 || toBits == 0 || fromBits > 8 || toBits > 8 {
		return nil, errors.New("invalid bit width")
	}
	acc := uint32(0)
	bits := uint(0)
	maxv := uint32((1 << toBits) - 1)
	maxAcc := uint32((1 << (fromBits + toBits - 1)) - 1)
	out := make([]byte, 0, (len(data)*int(fromBits)+int(toBits)-1)/int(toBits))

	for _, value := range data {
		if uint32(value)>>fromBits != 0 {
			return nil, errors.New("convertBits input value out of range")
		}
		acc = ((acc << fromBits) | uint32(value)) & maxAcc
		bits += fromBits
		for bits >= toBits {
			bits -= toBits
			out = append(out, byte((acc>>bits)&maxv))
		}
	}

	if pad {
		if bits > 0 {
			out = append(out, byte((acc<<(toBits-bits))&maxv))
		}
	} else if bits >= fromBits || ((acc<<(toBits-bits))&maxv) != 0 {
		return nil, errors.New("invalid non-zero or excess padding in convertBits")
	}

	return out, nil
}

func base58Decode(s string) ([]byte, error) {
	if s == "" {
		return nil, errors.New("empty base58 string")
	}
	n := big.NewInt(0)
	radix := big.NewInt(58)
	for i := 0; i < len(s); i++ {
		c := s[i]
		if int(c) >= len(base58Rev) || base58Rev[c] < 0 {
			return nil, fmt.Errorf("invalid base58 character %q", c)
		}
		n.Mul(n, radix)
		n.Add(n, big.NewInt(int64(base58Rev[c])))
	}

	decoded := n.Bytes()
	leadingZeros := 0
	for leadingZeros < len(s) && s[leadingZeros] == '1' {
		leadingZeros++
	}
	out := make([]byte, leadingZeros+len(decoded))
	copy(out[leadingZeros:], decoded)
	return out, nil
}

func base58Encode(b []byte) string {
	n := new(big.Int).SetBytes(b)
	radix := big.NewInt(58)
	zero := big.NewInt(0)
	mod := new(big.Int)

	var rev []byte
	for n.Cmp(zero) > 0 {
		n.DivMod(n, radix, mod)
		rev = append(rev, base58Alphabet[mod.Int64()])
	}
	for _, v := range b {
		if v != 0 {
			break
		}
		rev = append(rev, '1')
	}
	for i, j := 0, len(rev)-1; i < j; i, j = i+1, j-1 {
		rev[i], rev[j] = rev[j], rev[i]
	}
	return string(rev)
}

func base58CheckDecode(s string) ([]byte, error) {
	raw, err := base58Decode(s)
	if err != nil {
		return nil, err
	}
	if len(raw) < 5 {
		return nil, errors.New("base58check payload too short")
	}
	payload := raw[:len(raw)-4]
	checksum := raw[len(raw)-4:]
	h1 := sha256.Sum256(payload)
	h2 := sha256.Sum256(h1[:])
	for i := 0; i < 4; i++ {
		if checksum[i] != h2[i] {
			return nil, errors.New("invalid base58check checksum")
		}
	}
	return payload, nil
}

func base58CheckEncode(payload []byte) string {
	h1 := sha256.Sum256(payload)
	h2 := sha256.Sum256(h1[:])
	full := make([]byte, len(payload)+4)
	copy(full, payload)
	copy(full[len(payload):], h2[:4])
	return base58Encode(full)
}
