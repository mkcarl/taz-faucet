package zcash

import (
	"bytes"
	"testing"
)

func FuzzValidateTestnetAddress(f *testing.F) {
	pkh := bytes.Repeat([]byte{0x12}, 20)
	tmAddr := base58CheckEncode(append([]byte{0x1D, 0x25}, pkh...))
	t2Addr := base58CheckEncode(append([]byte{0x1C, 0xBA}, pkh...))

	sapRaw := bytes.Repeat([]byte{0x34}, 43)
	sap5, _ := convertBits(sapRaw, 8, 5, true)
	sapAddr, _ := bech32Encode("ztestsapling", sap5, encodingBech32)

	orchRaw := bytes.Repeat([]byte{0x56}, 43)
	var plain []byte
	plain = append(plain, byte(typecodeOrchard), byte(len(orchRaw)))
	plain = append(plain, orchRaw...)
	pad := hrpPadding16("utest")
	plain = append(plain, pad[:]...)
	jumbled, _ := F4Jumble(plain)
	ua5, _ := convertBits(jumbled, 8, 5, true)
	uaAddr, _ := bech32Encode("utest", ua5, encodingBech32m)

	seeds := []string{
		"",
		tmAddr,
		t2Addr,
		sapAddr,
		uaAddr,
		"t1Mainnet",
		"u1l8xunezsvhq8fgzfl7404m450nwnd76zshscn6nfys7vyz2ywyh4cc5daaq0c7q2su5lqfh23sp7fkf3kt27ve5948mzpfdvckzaect2jtte308mkwlycj2u0eac077wu70vqcetkxf",
		"utest1invalid",
		"ztestsapling1invalid",
	}
	for _, s := range seeds {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, addr string) {
		parsed, err := ValidateTestnetAddress(addr)
		if err != nil {
			return
		}
		if len(addr) == 0 || len(addr) > MaxAddressLen {
			t.Fatalf("accepted invalid length %d", len(addr))
		}
		if parsed.Normalized != addr {
			t.Fatalf("Normalized %q != input %q", parsed.Normalized, addr)
		}
		switch parsed.PaidReceiverType {
		case ReceiverOrchard, ReceiverSapling:
			if len(parsed.PaidReceiverRaw) != 43 {
				t.Fatalf("shielded receiver len = %d, want 43", len(parsed.PaidReceiverRaw))
			}
			if !parsed.HasShielded {
				t.Fatal("HasShielded = false for shielded receiver")
			}
		case ReceiverP2PKH, ReceiverP2SH:
			if len(parsed.PaidReceiverRaw) != 20 {
				t.Fatalf("transparent receiver len = %d, want 20", len(parsed.PaidReceiverRaw))
			}
			if parsed.HasShielded {
				t.Fatal("HasShielded = true for transparent receiver")
			}
		default:
			t.Fatalf("unexpected receiver type %q", parsed.PaidReceiverType)
		}

		again, err := ValidateTestnetAddress(parsed.Normalized)
		if err != nil {
			t.Fatalf("re-validation failed: %v", err)
		}
		if again.PaidReceiverType != parsed.PaidReceiverType || !bytes.Equal(again.PaidReceiverRaw, parsed.PaidReceiverRaw) {
			t.Fatal("re-validation produced different result")
		}
	})
}
