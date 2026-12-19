package jose

import (
	"crypto/ecdsa"
	"crypto/rsa"
	"encoding/json"
	"testing"
)

func TestMarshalJSONNilKeys(t *testing.T) {
	var ep *ecdsa.PublicKey
	var epr *ecdsa.PrivateKey
	var rp *rsa.PublicKey
	var rpr *rsa.PrivateKey
	for name, key := range map[string]any{
		"ecdsa public": ep, "ecdsa private": epr,
		"rsa public": rp, "rsa private": rpr,
	} {
		t.Run(name, func(t *testing.T) {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("MarshalJSON panicked: %v", r)
				}
			}()
			_, _ = json.Marshal(JSONWebKey{Key: key})
		})
	}
}
