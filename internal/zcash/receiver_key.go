package zcash

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
)

// ComputeReceiverKey computes HMAC-SHA256(hmacKey, []byte(rType) || rawReceiver)
// and returns the 64-character lowercase hexadecimal digest.
func ComputeReceiverKey(hmacKey []byte, rType ReceiverType, rawReceiver []byte) string {
	mac := hmac.New(sha256.New, hmacKey)
	_, _ = mac.Write([]byte(rType))
	_, _ = mac.Write(rawReceiver)
	return hex.EncodeToString(mac.Sum(nil))
}
