package zcash

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
)

type ReceiverType string

const (
	ReceiverOrchard ReceiverType = "orchard"
	ReceiverSapling ReceiverType = "sapling"
	ReceiverP2PKH   ReceiverType = "p2pkh"
	ReceiverP2SH    ReceiverType = "p2sh"
)

const (
	MaxAddressLen  = 512
	maxCompactSize = 0x02000000

	typecodeP2PKH   uint64 = 0x00
	typecodeP2SH    uint64 = 0x01
	typecodeSapling uint64 = 0x02
	typecodeOrchard uint64 = 0x03

	typecodeMetadataMin uint64 = 0xC0
	typecodeMetadataMax uint64 = 0xFC
)

type ParsedAddress struct {
	Normalized       string
	PaidReceiverType ReceiverType
	PaidReceiverRaw  []byte // 43 bytes for orchard/sapling, 20 bytes for p2pkh/p2sh
	HasShielded      bool
}

var unsupportedPrefixes = []string{
	// Mainnet
	"t1", "t3", "zs", "u1", "zu1", "tu1",
	// Regtest
	"zregtestsapling", "uregtest", "zuregtest", "turegtest",
	// TEX (ZIP-320)
	"tex1", "textest1",
	// Sprout
	"zc", "zt",
	// Viewing keys
	"uview", "uviewtest",
	"zxviews", "zxviewtestsapling",
	"zviews", "zviewtestsapling",
	"uivk", "uivktest",
	"uvf", "uvftest",
	"uvi", "uvitest",
	// Revision 2 testnet UAs (only Revision 0 utest1... is accepted)
	"zutest1", "tutest1",
}

// ValidateTestnetAddress performs pure-Go offline validation of a Zcash testnet address.
// Supported formats: tm... (P2PKH), t2... (P2SH), ztestsapling1... (Sapling), utest1... (ZIP-316 UA).
func ValidateTestnetAddress(addr string) (ParsedAddress, error) {
	if addr == "" {
		return ParsedAddress{}, errors.New("empty address")
	}
	if len(addr) > MaxAddressLen {
		return ParsedAddress{}, fmt.Errorf("address length %d exceeds maximum %d", len(addr), MaxAddressLen)
	}
	for i := 0; i < len(addr); i++ {
		b := addr[i]
		if b <= 0x20 || b >= 0x7f {
			return ParsedAddress{}, errors.New("address contains whitespace, control, or non-ASCII character")
		}
	}

	lower := strings.ToLower(addr)
	if !strings.HasPrefix(lower, "ztestsapling1") {
		for _, prefix := range unsupportedPrefixes {
			if strings.HasPrefix(lower, prefix) {
				return ParsedAddress{}, fmt.Errorf("unsupported or non-testnet address prefix %q", prefix)
			}
		}
	}

	switch {
	case strings.HasPrefix(addr, "tm"):
		return parseTransparentAddress(addr, [2]byte{0x1D, 0x25}, ReceiverP2PKH)
	case strings.HasPrefix(addr, "t2"):
		return parseTransparentAddress(addr, [2]byte{0x1C, 0xBA}, ReceiverP2SH)
	case strings.HasPrefix(addr, "ztestsapling1"):
		return parseSaplingTestnetAddress(addr)
	case strings.HasPrefix(addr, "utest1"):
		return decodeUnifiedAddress(addr, "utest")
	default:
		return ParsedAddress{}, errors.New("unrecognized testnet address prefix")
	}
}

func parseTransparentAddress(addr string, expectedPrefix [2]byte, rType ReceiverType) (ParsedAddress, error) {
	payload, err := base58CheckDecode(addr)
	if err != nil {
		return ParsedAddress{}, fmt.Errorf("invalid transparent address: %w", err)
	}
	if len(payload) != 22 {
		return ParsedAddress{}, fmt.Errorf("invalid transparent payload length %d: expected 22", len(payload))
	}
	if payload[0] != expectedPrefix[0] || payload[1] != expectedPrefix[1] {
		return ParsedAddress{}, fmt.Errorf("invalid transparent version prefix [0x%02x, 0x%02x]", payload[0], payload[1])
	}
	raw := make([]byte, 20)
	copy(raw, payload[2:22])
	return ParsedAddress{
		Normalized:       addr,
		PaidReceiverType: rType,
		PaidReceiverRaw:  raw,
		HasShielded:      false,
	}, nil
}

func parseSaplingTestnetAddress(addr string) (ParsedAddress, error) {
	hrp, data5bit, enc, err := bech32DecodeStrictLower(addr)
	if err != nil {
		return ParsedAddress{}, fmt.Errorf("invalid sapling address: %w", err)
	}
	if enc != encodingBech32 {
		return ParsedAddress{}, errors.New("sapling address must use Bech32 checksum, not Bech32m")
	}
	if hrp != "ztestsapling" {
		return ParsedAddress{}, fmt.Errorf("unexpected sapling HRP %q", hrp)
	}
	raw, err := convertBits(data5bit, 5, 8, false)
	if err != nil {
		return ParsedAddress{}, fmt.Errorf("invalid sapling bit conversion: %w", err)
	}
	if len(raw) != 43 {
		return ParsedAddress{}, fmt.Errorf("invalid sapling payload length %d: expected 43", len(raw))
	}
	return ParsedAddress{
		Normalized:       addr,
		PaidReceiverType: ReceiverSapling,
		PaidReceiverRaw:  raw,
		HasShielded:      true,
	}, nil
}

func hrpPadding16(hrp string) [16]byte {
	var pad [16]byte
	copy(pad[:], hrp)
	return pad
}

func readCompactSize(b []byte) (uint64, []byte, error) {
	if len(b) < 1 {
		return 0, nil, errors.New("unexpected EOF reading CompactSize")
	}
	prefix := b[0]
	var val uint64
	var rest []byte
	switch {
	case prefix < 253:
		val = uint64(prefix)
		rest = b[1:]
	case prefix == 253:
		if len(b) < 3 {
			return 0, nil, errors.New("truncated 16-bit CompactSize")
		}
		val = uint64(binary.LittleEndian.Uint16(b[1:3]))
		if val < 253 {
			return 0, nil, errors.New("non-canonical 16-bit CompactSize")
		}
		rest = b[3:]
	case prefix == 254:
		if len(b) < 5 {
			return 0, nil, errors.New("truncated 32-bit CompactSize")
		}
		val = uint64(binary.LittleEndian.Uint32(b[1:5]))
		if val < 0x10000 {
			return 0, nil, errors.New("non-canonical 32-bit CompactSize")
		}
		rest = b[5:]
	default:
		if len(b) < 9 {
			return 0, nil, errors.New("truncated 64-bit CompactSize")
		}
		val = binary.LittleEndian.Uint64(b[1:9])
		if val < 0x100000000 {
			return 0, nil, errors.New("non-canonical 64-bit CompactSize")
		}
		rest = b[9:]
	}
	if val > maxCompactSize {
		return 0, nil, fmt.Errorf("CompactSize 0x%x exceeds maximum 0x%x", val, maxCompactSize)
	}
	return val, rest, nil
}

func decodeUnifiedAddress(addr, expectedHRP string) (ParsedAddress, error) {
	hrp, data5bit, enc, err := bech32DecodeStrictLower(addr)
	if err != nil {
		return ParsedAddress{}, fmt.Errorf("invalid unified address: %w", err)
	}
	if enc != encodingBech32m {
		return ParsedAddress{}, errors.New("unified address must use Bech32m checksum")
	}
	if hrp != expectedHRP {
		return ParsedAddress{}, fmt.Errorf("unexpected unified address HRP %q: expected %q", hrp, expectedHRP)
	}
	if len(expectedHRP) > 16 {
		return ParsedAddress{}, errors.New("HRP exceeds 16 bytes")
	}

	jumbled, err := convertBits(data5bit, 5, 8, false)
	if err != nil {
		return ParsedAddress{}, fmt.Errorf("invalid unified address bit conversion: %w", err)
	}
	if len(jumbled) < F4JumbleMinLen {
		return ParsedAddress{}, fmt.Errorf("unified address payload too short: %d bytes", len(jumbled))
	}

	plain, err := F4JumbleInv(jumbled)
	if err != nil {
		return ParsedAddress{}, fmt.Errorf("F4Jumble inverse failed: %w", err)
	}

	expectedPad := hrpPadding16(hrp)
	if !bytes.Equal(plain[len(plain)-16:], expectedPad[:]) {
		return ParsedAddress{}, errors.New("invalid unified address HRP padding")
	}

	rest := plain[:len(plain)-16]
	if len(rest) == 0 {
		return ParsedAddress{}, errors.New("unified address contains no receivers")
	}

	var (
		hasPrev    bool
		prevType   uint64
		hasP2PKH   bool
		hasP2SH    bool
		saplingRaw []byte
		orchardRaw []byte
		itemCount  int
	)

	for len(rest) > 0 {
		var tc uint64
		tc, rest, err = readCompactSize(rest)
		if err != nil {
			return ParsedAddress{}, fmt.Errorf("invalid receiver typecode: %w", err)
		}

		if hasPrev && tc <= prevType {
			return ParsedAddress{}, fmt.Errorf("unified address typecodes not strictly ascending (%d after %d)", tc, prevType)
		}
		hasPrev = true
		prevType = tc

		var length uint64
		length, rest, err = readCompactSize(rest)
		if err != nil {
			return ParsedAddress{}, fmt.Errorf("invalid receiver length: %w", err)
		}
		if length > uint64(len(rest)) {
			return ParsedAddress{}, errors.New("receiver length exceeds remaining payload")
		}
		val := rest[:length]
		rest = rest[length:]
		itemCount++

		switch tc {
		case typecodeP2PKH:
			if len(val) != 20 {
				return ParsedAddress{}, fmt.Errorf("invalid P2PKH receiver length %d", len(val))
			}
			if hasP2SH {
				return ParsedAddress{}, errors.New("unified address cannot contain both P2PKH and P2SH")
			}
			hasP2PKH = true
		case typecodeP2SH:
			if len(val) != 20 {
				return ParsedAddress{}, fmt.Errorf("invalid P2SH receiver length %d", len(val))
			}
			if hasP2PKH {
				return ParsedAddress{}, errors.New("unified address cannot contain both P2PKH and P2SH")
			}
			hasP2SH = true
		case typecodeSapling:
			if len(val) != 43 {
				return ParsedAddress{}, fmt.Errorf("invalid Sapling receiver length %d", len(val))
			}
			saplingRaw = append([]byte(nil), val...)
		case typecodeOrchard:
			if len(val) != 43 {
				return ParsedAddress{}, fmt.Errorf("invalid Orchard receiver length %d", len(val))
			}
			orchardRaw = append([]byte(nil), val...)
		default:
			if tc >= typecodeMetadataMin && tc <= typecodeMetadataMax {
				return ParsedAddress{}, fmt.Errorf("unsupported ZIP-316 metadata/MUST-understand typecode 0x%x", tc)
			}
			// Non-metadata unknown receiver typecode (e.g. ZIP-316 experimental 0xFFFA..0xFFFF) is ignored
			// per ZIP-316 forward-compatibility rules, provided a supported shielded receiver is present.
		}
	}

	if itemCount == 0 {
		return ParsedAddress{}, errors.New("unified address contains no receivers")
	}

	if len(orchardRaw) > 0 {
		return ParsedAddress{
			Normalized:       addr,
			PaidReceiverType: ReceiverOrchard,
			PaidReceiverRaw:  orchardRaw,
			HasShielded:      true,
		}, nil
	}
	if len(saplingRaw) > 0 {
		return ParsedAddress{
			Normalized:       addr,
			PaidReceiverType: ReceiverSapling,
			PaidReceiverRaw:  saplingRaw,
			HasShielded:      true,
		}, nil
	}

	return ParsedAddress{}, errors.New("transparent-only unified addresses are rejected")
}
