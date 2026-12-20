package legacykey

import (
	"crypto/md5"
	"encoding/hex"
	"testing"
)

func TestRound27LegacyKeyDerivationMatchesEVPBytesToKey(t *testing.T) {
	got := Key([]byte("password"), 16)
	want, _ := hex.DecodeString("5f4dcc3b5aa765d61d8327deb882cf99")
	if string(got) != string(want) {
		t.Fatalf("MD5 EVP_BytesToKey mismatch: got %x want %x", got, want)
	}
	long := Key([]byte("password"), 32)
	first := md5.Sum([]byte("password"))
	secondInput := append(append([]byte(nil), first[:]...), []byte("password")...)
	second := md5.Sum(secondInput)
	two := append(first[:], second[:]...)
	if string(long) != string(two) {
		t.Fatalf("long EVP_BytesToKey mismatch: got %x want %x", long, two)
	}
}
