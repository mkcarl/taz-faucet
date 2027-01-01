package zcash

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
)

func TestValidateTestnetAddress_TransparentAndSapling(t *testing.T) {
	pkh := bytes.Repeat([]byte{0xab}, 20)
	tmPayload := append([]byte{0x1D, 0x25}, pkh...)
	tmAddr := base58CheckEncode(tmPayload)
	if !strings.HasPrefix(tmAddr, "tm") {
		t.Fatalf("unexpected P2PKH prefix: %s", tmAddr)
	}

	parsedTM, err := ValidateTestnetAddress(tmAddr)
	if err != nil {
		t.Fatalf("ValidateTestnetAddress(%s): %v", tmAddr, err)
	}
	if parsedTM.PaidReceiverType != ReceiverP2PKH || !bytes.Equal(parsedTM.PaidReceiverRaw, pkh) || parsedTM.HasShielded {
		t.Fatalf("unexpected P2PKH parse result: %+v", parsedTM)
	}

	sh := bytes.Repeat([]byte{0xcd}, 20)
	t2Payload := append([]byte{0x1C, 0xBA}, sh...)
	t2Addr := base58CheckEncode(t2Payload)
	if !strings.HasPrefix(t2Addr, "t2") {
		t.Fatalf("unexpected P2SH prefix: %s", t2Addr)
	}

	parsedT2, err := ValidateTestnetAddress(t2Addr)
	if err != nil {
		t.Fatalf("ValidateTestnetAddress(%s): %v", t2Addr, err)
	}
	if parsedT2.PaidReceiverType != ReceiverP2SH || !bytes.Equal(parsedT2.PaidReceiverRaw, sh) || parsedT2.HasShielded {
		t.Fatalf("unexpected P2SH parse result: %+v", parsedT2)
	}

	saplingRaw := bytes.Repeat([]byte{0x42}, 43)
	sap5, err := convertBits(saplingRaw, 8, 5, true)
	if err != nil {
		t.Fatal(err)
	}
	sapAddr, err := bech32Encode("ztestsapling", sap5, encodingBech32)
	if err != nil {
		t.Fatal(err)
	}
	parsedSap, err := ValidateTestnetAddress(sapAddr)
	if err != nil {
		t.Fatalf("ValidateTestnetAddress(%s): %v", sapAddr, err)
	}
	if parsedSap.PaidReceiverType != ReceiverSapling || !bytes.Equal(parsedSap.PaidReceiverRaw, saplingRaw) || !parsedSap.HasShielded {
		t.Fatalf("unexpected Sapling parse result: %+v", parsedSap)
	}

	// Sapling negative cases: Bech32m checksum, uppercase, mixed-case, wrong length
	sapBech32m, _ := bech32Encode("ztestsapling", sap5, encodingBech32m)
	if _, err := ValidateTestnetAddress(sapBech32m); err == nil {
		t.Fatal("expected Bech32m ztestsapling address to be rejected")
	}
	if _, err := ValidateTestnetAddress(strings.ToUpper(sapAddr)); err == nil {
		t.Fatal("expected uppercase ztestsapling address to be rejected")
	}
	if _, err := ValidateTestnetAddress("Ztestsapling" + sapAddr[12:]); err == nil {
		t.Fatal("expected mixed-case ztestsapling address to be rejected")
	}

	sap42, _ := convertBits(bytes.Repeat([]byte{0x42}, 42), 8, 5, true)
	sapShort, _ := bech32Encode("ztestsapling", sap42, encodingBech32)
	if _, err := ValidateTestnetAddress(sapShort); err == nil {
		t.Fatal("expected 42-byte ztestsapling address to be rejected")
	}

	// Transparent negative cases: corrupted checksum, wrong length, mainnet prefixes
	badTM := tmAddr[:len(tmAddr)-1] + "1"
	if badTM == tmAddr {
		badTM = tmAddr[:len(tmAddr)-1] + "2"
	}
	if _, err := ValidateTestnetAddress(badTM); err == nil {
		t.Fatal("expected corrupted checksum tm address to be rejected")
	}
	shortTM := base58CheckEncode(append([]byte{0x1D, 0x25}, make([]byte, 19)...))
	if _, err := ValidateTestnetAddress(shortTM); err == nil {
		t.Fatal("expected 21-byte tm payload to be rejected")
	}
	mainnetT1 := base58CheckEncode(append([]byte{0x1C, 0xB8}, pkh...))
	if _, err := ValidateTestnetAddress(mainnetT1); err == nil {
		t.Fatalf("expected mainnet t1 address %s to be rejected", mainnetT1)
	}
	mainnetT3 := base58CheckEncode(append([]byte{0x1C, 0xBD}, sh...))
	if _, err := ValidateTestnetAddress(mainnetT3); err == nil {
		t.Fatalf("expected mainnet t3 address %s to be rejected", mainnetT3)
	}
}

func TestValidateTestnetAddress_Rejections(t *testing.T) {
	sap5, _ := convertBits(bytes.Repeat([]byte{0x11}, 43), 8, 5, true)
	validSap, _ := bech32Encode("ztestsapling", sap5, encodingBech32)
	mainnetZS, _ := bech32Encode("zs", sap5, encodingBech32)
	regtestSap, _ := bech32Encode("zregtestsapling", sap5, encodingBech32)

	rejects := []string{
		"",
		" " + validSap,
		validSap + " ",
		validSap[:10] + " " + validSap[10:],
		validSap + "\n",
		validSap + "\x00",
		validSap + "\x7f",
		strings.Repeat("a", MaxAddressLen+1),
		mainnetZS,
		regtestSap,
		"t1UnvalidMainnetP2PKH",
		"t3UnvalidMainnetP2SH",
		"u1mainnetua",
		"uregtest1regtestua",
		"tex1qinvalidmainnettex",
		"textest1qinvalidtestnettex",
		"zc99sproutmainnet",
		"zt99sprouttestnet",
		"uview1something",
		"uviewtest1something",
		"zxviews1something",
		"zxviewtestsapling1something",
		"zviews1something",
		"zviewtestsapling1something",
		"zutest1something",
		"tutest1something",
	}

	for _, addr := range rejects {
		if _, err := ValidateTestnetAddress(addr); err == nil {
			t.Errorf("expected rejection for %q", addr)
		}
	}
}

func TestComputeReceiverKey(t *testing.T) {
	key := bytes.Repeat([]byte{0x55}, 32)
	orchardRaw := bytes.Repeat([]byte{0x03}, 43)
	saplingRaw := bytes.Repeat([]byte{0x02}, 43)
	p2pkhRaw := bytes.Repeat([]byte{0x00}, 20)

	got := ComputeReceiverKey(key, ReceiverOrchard, orchardRaw)
	if len(got) != 64 {
		t.Fatalf("expected 64-char hex key, got %d", len(got))
	}

	mac := hmac.New(sha256.New, key)
	mac.Write([]byte("orchard"))
	mac.Write(orchardRaw)
	want := hex.EncodeToString(mac.Sum(nil))
	if got != want {
		t.Fatalf("ComputeReceiverKey = %q, want %q", got, want)
	}

	// Receiver priority in UA: Orchard > Sapling > P2PKH
	ua := encodeTestUnified(t, "utest", []tlvItem{
		{tc: typecodeP2PKH, val: p2pkhRaw},
		{tc: typecodeSapling, val: saplingRaw},
		{tc: typecodeOrchard, val: orchardRaw},
	})
	parsed, err := ValidateTestnetAddress(ua)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.PaidReceiverType != ReceiverOrchard {
		t.Fatalf("expected Orchard priority, got %s", parsed.PaidReceiverType)
	}
	if ComputeReceiverKey(key, parsed.PaidReceiverType, parsed.PaidReceiverRaw) != want {
		t.Fatal("receiver key for UA did not match Orchard receiver key")
	}
}
