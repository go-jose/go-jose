package jose

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"testing"
)

func TestThumbprintNilECDSAPublicKey(t *testing.T) {
	var key *ecdsa.PublicKey
	jwk := JSONWebKey{Key: key}
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("Thumbprint panicked on a nil ECDSA public key: %v", r)
		}
	}()
	if _, err := jwk.Thumbprint(crypto.SHA256); err == nil {
		t.Fatal("Thumbprint accepted a nil ECDSA public key")
	}
}

func TestThumbprintNilRSAPublicKey(t *testing.T) {
	var key *rsa.PublicKey
	jwk := JSONWebKey{Key: key}
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("Thumbprint panicked on a nil RSA public key: %v", r)
		}
	}()
	if _, err := jwk.Thumbprint(crypto.SHA256); err == nil {
		t.Fatal("Thumbprint accepted a nil RSA public key")
	}
}
