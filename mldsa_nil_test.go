//go:build go1.27

package jose

import (
	"crypto/mldsa"
	"testing"
)

func TestMLDSARawJWKWithNilPrivateKey(t *testing.T) {
	var key *mldsa.PrivateKey
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("mldsaRawJWK panicked on a nil private key: %v", r)
		}
	}()
	_, _, _ = mldsaRawJWK(key)
}

func TestMLDSAThumbprintInputWithNilPrivateKey(t *testing.T) {
	var key *mldsa.PrivateKey
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("mldsaThumbprintInput panicked on a nil private key: %v", r)
		}
	}()
	_, _, _ = mldsaThumbprintInput(key)
}
