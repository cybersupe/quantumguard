package store

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
)

func Seal(key [32]byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func Digest(b []byte) [32]byte { return sha256.Sum256(b) }
