package jose

import (
	"crypto/ecdsa"
	"crypto/rsa"
	"testing"
)

func TestValidNilECDSAPrivateKey(t *testing.T) {
	var key *ecdsa.PrivateKey
	jwk := JSONWebKey{Key: key}
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("Valid panicked on a nil ECDSA private key: %v", r)
		}
	}()
	if jwk.Valid() {
		t.Fatal("Valid accepted a nil ECDSA private key")
	}
}

func TestValidNilRSAPrivateKey(t *testing.T) {
	var key *rsa.PrivateKey
	jwk := JSONWebKey{Key: key}
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("Valid panicked on a nil RSA private key: %v", r)
		}
	}()
	if jwk.Valid() {
		t.Fatal("Valid accepted a nil RSA private key")
	}
}
