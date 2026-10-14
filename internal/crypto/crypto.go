// Package crypto provides AES-GCM encryption for secrets at rest
// (upstream API keys, virtual keys).
package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
)

// envelopePrefix makes encrypted values self-describing and versionable.
const envelopePrefix = "v1:"

// Encrypt encrypts plaintext with AES-GCM under key (32 bytes) and returns
// "v1:base64(nonce || ciphertext)".
func Encrypt(key []byte, plaintext string) (string, error) {
	gcm, err := newGCM(key)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	sealed := gcm.Seal(nonce, nonce, []byte(plaintext), nil)
	return envelopePrefix + base64.RawStdEncoding.EncodeToString(sealed), nil
}

// Decrypt reverses Encrypt. It returns an error for malformed envelopes,
// wrong keys, or tampered ciphertext.
func Decrypt(key []byte, payload string) (string, error) {
	gcm, err := newGCM(key)
	if err != nil {
		return "", err
	}
	raw, err := base64.RawStdEncoding.DecodeString(strings.TrimPrefix(payload, envelopePrefix))
	if err != nil || !strings.HasPrefix(payload, envelopePrefix) {
		return "", errors.New("crypto: malformed encrypted value")
	}
	if len(raw) < gcm.NonceSize() {
		return "", errors.New("crypto: encrypted value too short")
	}
	nonce, ciphertext := raw[:gcm.NonceSize()], raw[gcm.NonceSize():]
	plain, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return "", fmt.Errorf("crypto: decrypt: %w", err)
	}
	return string(plain), nil
}

func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("crypto: %w", err)
	}
	return cipher.NewGCM(block)
}
