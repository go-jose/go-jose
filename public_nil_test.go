package jose

import (
	"crypto/ecdsa"
	"crypto/rsa"
	"testing"
)

func TestPublicNilECDSAPrivateKey(t *testing.T) {
	var key *ecdsa.PrivateKey
	jwk := JSONWebKey{Key: key}
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("Public panicked on a nil ECDSA private key: %v", r)
		}
	}()
	_ = jwk.Public()
}

func TestPublicNilRSAPrivateKey(t *testing.T) {
	var key *rsa.PrivateKey
	jwk := JSONWebKey{Key: key}
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("Public panicked on a nil RSA private key: %v", r)
		}
	}()
	_ = jwk.Public()
}
