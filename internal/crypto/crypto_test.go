package crypto

import (
	"bytes"
	"testing"
)

func TestOpenNeedsTheSameAssociatedData(t *testing.T) {
	key := make([]byte, KeySize)
	sealed, err := Seal(key, []byte("token"), []byte("github\napi.github.com"))
	if err != nil {
		t.Fatal(err)
	}
	plaintext, err := Open(key, sealed, []byte("github\napi.github.com"))
	if err != nil || !bytes.Equal(plaintext, []byte("token")) {
		t.Fatalf("Open = %q, %v", plaintext, err)
	}
	if _, err := Open(key, sealed, []byte("github\nevil.example")); err == nil {
		t.Fatal("Open succeeded with different associated data")
	}
}
