package crypto_test

import (
	"encoding/base64"
	"testing"

	"github.com/Segners/PachinGo/internal/crypto"
)

func isolateCryptoKey(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("APPDATA", dir)
	t.Setenv("XDG_CONFIG_HOME", dir)
}

func TestEncryptDecrypt(t *testing.T) {
	isolateCryptoKey(t)
	enc, err := crypto.Encrypt("s3cret!")
	if err != nil {
		t.Fatal(err)
	}
	if enc == "" || enc == "s3cret!" {
		t.Fatal("expected ciphertext")
	}
	plain, err := crypto.Decrypt(enc)
	if err != nil {
		t.Fatal(err)
	}
	if plain != "s3cret!" {
		t.Fatalf("got %q", plain)
	}
}

func TestEncryptRandomNonceAndTamperDetection(t *testing.T) {
	isolateCryptoKey(t)
	enc1, err := crypto.Encrypt("same-secret")
	if err != nil {
		t.Fatal(err)
	}
	enc2, err := crypto.Encrypt("same-secret")
	if err != nil {
		t.Fatal(err)
	}
	if enc1 == enc2 {
		t.Fatal("expected distinct ciphertexts due to random AES-GCM nonce")
	}

	// Flip 1 bit in ciphertext -> AES-GCM authentication tag must reject it.
	raw, err := base64.StdEncoding.DecodeString(enc1)
	if err != nil {
		t.Fatal(err)
	}
	raw[len(raw)-1] ^= 0x01
	tampered := base64.StdEncoding.EncodeToString(raw)
	if _, err := crypto.Decrypt(tampered); err == nil {
		t.Fatal("expected AES-GCM auth failure on tampered ciphertext")
	}

	if _, err := crypto.Decrypt("not-base64!!!"); err == nil {
		t.Fatal("expected error on invalid base64")
	}
	if _, err := crypto.Decrypt(base64.StdEncoding.EncodeToString([]byte("short"))); err == nil {
		t.Fatal("expected error on too-short ciphertext")
	}
}

func TestFingerprintDeterministic(t *testing.T) {
	isolateCryptoKey(t)
	fp1, err := crypto.Fingerprint()
	if err != nil {
		t.Fatal(err)
	}
	fp2, err := crypto.Fingerprint()
	if err != nil {
		t.Fatal(err)
	}
	if len(fp1) != 16 || fp1 != fp2 {
		t.Fatalf("unexpected fingerprint: %q vs %q", fp1, fp2)
	}
}
