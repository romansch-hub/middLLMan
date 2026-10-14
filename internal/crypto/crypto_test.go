package crypto

import (
	"crypto/rand"
	"encoding/base64"
	"os"
	"strings"
	"testing"
)

func testKey(t *testing.T) []byte {
	t.Helper()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	return key
}

func TestEncryptDecryptRoundTrip(t *testing.T) {
	key := testKey(t)
	for _, plaintext := range []string{"", "sk-secret-upstream-key", "unicode: ümläut 🔑"} {
		enc, err := Encrypt(key, plaintext)
		if err != nil {
			t.Fatalf("Encrypt(%q): %v", plaintext, err)
		}
		if plaintext != "" && strings.Contains(enc, plaintext) {
			t.Fatalf("ciphertext %q contains plaintext %q", enc, plaintext)
		}
		dec, err := Decrypt(key, enc)
		if err != nil {
			t.Fatalf("Decrypt(%q): %v", enc, err)
		}
		if dec != plaintext {
			t.Fatalf("round trip = %q, want %q", dec, plaintext)
		}
	}
}

func TestEncryptUsesRandomNonce(t *testing.T) {
	key := testKey(t)
	a, err := Encrypt(key, "same-plaintext")
	if err != nil {
		t.Fatal(err)
	}
	b, err := Encrypt(key, "same-plaintext")
	if err != nil {
		t.Fatal(err)
	}
	if a == b {
		t.Fatal("two encryptions of the same plaintext produced the same ciphertext")
	}
}

func TestDecryptWrongKey(t *testing.T) {
	enc, err := Encrypt(testKey(t), "secret")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Decrypt(testKey(t), enc); err == nil {
		t.Fatal("Decrypt with a different key succeeded")
	}
}

func TestDecryptTampered(t *testing.T) {
	key := testKey(t)
	enc, err := Encrypt(key, "secret")
	if err != nil {
		t.Fatal(err)
	}
	tampered := enc[:len(enc)-2] + "xx"
	if _, err := Decrypt(key, tampered); err == nil {
		t.Fatal("Decrypt of tampered ciphertext succeeded")
	}
}

func TestDecryptMalformed(t *testing.T) {
	key := testKey(t)
	for _, payload := range []string{"", "not-base64!!!", "plaintext", "v1:", "v1:AAAA"} {
		if _, err := Decrypt(key, payload); err == nil {
			t.Fatalf("Decrypt(%q) succeeded, want error", payload)
		}
	}
}

func TestLoadKeyFromEnv(t *testing.T) {
	key := testKey(t)
	t.Setenv("MLLM_ENCRYPTION_KEY", base64.StdEncoding.EncodeToString(key))
	t.Setenv("MLLM_ENCRYPTION_KEY_FILE", t.TempDir()+"/should-not-be-created")
	got, err := LoadKey()
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(key) {
		t.Fatal("LoadKey did not return the env key")
	}
}

func TestLoadKeyFromEnvRejectsBadKey(t *testing.T) {
	t.Setenv("MLLM_ENCRYPTION_KEY", base64.StdEncoding.EncodeToString([]byte("too-short")))
	if _, err := LoadKey(); err == nil {
		t.Fatal("LoadKey accepted a short key")
	}
}

func TestLoadKeyGeneratesAndReusesFile(t *testing.T) {
	t.Setenv("MLLM_ENCRYPTION_KEY", "")
	path := t.TempDir() + "/key"
	t.Setenv("MLLM_ENCRYPTION_KEY_FILE", path)

	first, err := LoadKey()
	if err != nil {
		t.Fatal(err)
	}
	if len(first) != 32 {
		t.Fatalf("generated key has %d bytes, want 32", len(first))
	}
	second, err := LoadKey()
	if err != nil {
		t.Fatal(err)
	}
	if string(first) != string(second) {
		t.Fatal("LoadKey did not reuse the generated key file")
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("key file permissions = %o, want 600", perm)
	}
}
