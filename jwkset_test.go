/*-
 * Copyright 2026 The Go JOSE Authors.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package jose

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	jsonv1 "encoding/json"
	"errors"
	"fmt"
	"reflect"
	"testing"
)

func marshalJWKForTest(t *testing.T, k JSONWebKey) string {
	t.Helper()
	b, err := k.MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func mldsaPublicJWKForTest(t *testing.T, kid string) JSONWebKey {
	t.Helper()
	priv, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	return JSONWebKey{Key: priv.PublicKey(), KeyID: kid, Algorithm: string(MLDSA44)}
}

func TestParseJSONWebKeySetMixed(t *testing.T) {
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecJWK := marshalJWKForTest(t, JSONWebKey{Key: &ec.PublicKey, KeyID: "ec1", Algorithm: "ES256"})
	akpJWK := marshalJWKForTest(t, mldsaPublicJWKForTest(t, "akp1"))

	// The unknown key has members that would fail if they were decoded.
	unknown := `{"kty":"FUTURE","kid":"fut1","n":"!!not base64!!","x5c":["@@@"]}`
	badCurve := `{"kty":"EC","kid":"p224","crv":"P-224","x":"AQ","y":"AQ"}`

	data := fmt.Sprintf(`{"keys":[%s,%s,%s,%s]}`, ecJWK, unknown, akpJWK, badCurve)
	set, err := ParseJSONWebKeySet([]byte(data), nil)
	if err != nil {
		t.Fatal(err)
	}

	keys := set.Keys
	if len(keys) != 2 || keys[0].KeyID != "ec1" || keys[1].KeyID != "akp1" {
		t.Fatalf("unexpected keys: %+v", keys)
	}
	if _, ok := keys[1].Key.(*mldsa.PublicKey); !ok {
		t.Errorf("AKP key is %T, want *mldsa.PublicKey", keys[1].Key)
	}
}

// unknownValue returns a "kty", "crv" or "alg" value that will never be
// registered: RFC 6963 reserves the "example" URN namespace for examples, and
// RFC 7517 allows these members to be such Collision-Resistant Names. Tests use
// it so that they can't start failing when go-jose learns about a new key
// type, curve or algorithm. Keys like these are what OSKAN (OpenID Signing Key
// and Algorithm Negotiation) GREASE entries look like.
func unknownValue(name string) string {
	return "urn:example:go-jose:" + name
}

// fixedBytes returns n bytes of b, base64url encoded. Tests use it as key
// material that has the right shape but is not a valid key.
func fixedBytes(n int, b byte) string {
	return base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{b}, n))
}

func TestParseJSONWebKeySetSkipsKeys(t *testing.T) {
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecJWK := marshalJWKForTest(t, JSONWebKey{Key: &ec.PublicKey, KeyID: "ec1", Algorithm: "ES256"})
	mldsa44 := string(MLDSA44)

	// rsaN is a well-formed RSA modulus. x and y are not a point on P-256.
	rsaN, x, y := fixedBytes(256, 0xc3), fixedBytes(32, 1), fixedBytes(32, 2)
	alg, crv, kty := unknownValue("alg"), unknownValue("crv"), unknownValue("kty")

	// dupJWK is a valid key, apart from the duplicate member name.
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	otherJWK := marshalJWKForTest(t, JSONWebKey{Key: &other.PublicKey, KeyID: "ec2", Algorithm: "ES256"})
	dupJWK := func(member string) string { return "{" + member + "," + otherJWK[1:] }

	// RFC 7517, Section 5: "Implementations SHOULD ignore JWKs within a JWK Set
	// that use "kty" (key type) values that are not understood by them, that
	// are missing required members, or for which values are out of the
	// supported ranges."
	tests := []struct {
		name string
		key  string
	}{
		// Unknown key types. The rest of the key is not looked at.
		{"unknown kty", `{"kty":"` + kty + `","alg":"` + alg + `","x":"` + x + `"}`},
		{"unknown kty, invalid members", `{"kty":"` + kty + `","n":"!!not base64!!","x5c":["@@@"]}`},
		{"unknown kty, private members", `{"kty":"` + kty + `","d":"` + x + `","k":"` + x + `"}`},
		{"missing kty", `{"kid":"a","x":"` + x + `"}`},
		{"kty not a string", `{"kty":1}`},

		// Known key types with an unknown algorithm and invalid key material.
		// For AKP keys, "alg" decides how "pub" is read, so an unknown "alg" is
		// enough to leave the key out.
		{"AKP, unknown alg", `{"kty":"AKP","alg":"` + alg + `","pub":"` + fixedBytes(1312, 7) + `"}`},
		{"RSA, unknown alg, invalid e", `{"kty":"RSA","alg":"` + alg + `","n":"` + rsaN + `","e":"` + fixedBytes(32, 0xff) + `"}`},
		{"EC, unknown alg, invalid point", `{"kty":"EC","crv":"P-256","alg":"` + alg + `","x":"` + x + `","y":"` + y + `"}`},
		{"OKP, unknown alg, wrong length", `{"kty":"OKP","crv":"Ed25519","alg":"` + alg + `","x":"` + fixedBytes(48, 1) + `"}`},
		{"alg not a string", `{"kty":"RSA","alg":256,"n":"` + rsaN + `","e":"AQAB"}`},

		// Known key types with an unknown curve.
		{"EC, unknown crv", `{"kty":"EC","crv":"` + crv + `","alg":"ES256","x":"` + x + `","y":"` + y + `"}`},
		{"OKP, unknown crv", `{"kty":"OKP","crv":"` + crv + `","x":"` + x + `"}`},
		{"EC, unsupported crv", `{"kty":"EC","crv":"secp256k1","x":"` + x + `","y":"` + y + `"}`},

		// Missing required members.
		{"RSA without n", `{"kty":"RSA","e":"AQAB"}`},
		{"RSA without e", `{"kty":"RSA","n":"` + rsaN + `"}`},
		{"EC without crv", `{"kty":"EC","x":"` + x + `","y":"` + y + `"}`},
		{"EC without x", `{"kty":"EC","crv":"P-256","y":"` + y + `"}`},
		{"EC without y", `{"kty":"EC","crv":"P-256","x":"` + x + `"}`},
		{"OKP without crv", `{"kty":"OKP","x":"` + x + `"}`},
		{"OKP without x", `{"kty":"OKP","crv":"Ed25519"}`},
		{"AKP without alg", `{"kty":"AKP","pub":"` + fixedBytes(1312, 7) + `"}`},
		{"AKP without pub", `{"kty":"AKP","alg":"` + mldsa44 + `"}`},
		{"oct without k", `{"kty":"oct"}`},

		// Values out of the supported ranges.
		{"EC, point not on the curve", `{"kty":"EC","crv":"P-256","alg":"ES256","x":"` + x + `","y":"` + y + `"}`},
		{"EC, short coordinates", `{"kty":"EC","crv":"P-256","x":"AQ","y":"AQ"}`},
		{"RSA, n not base64", `{"kty":"RSA","n":"!!","e":"AQAB"}`},
		{"AKP, pub of the wrong length", `{"kty":"AKP","alg":"` + mldsa44 + `","pub":"AQ"}`},

		// Duplicate member names (RFC 7517, Section 4).
		{"duplicate kid", dupJWK(`"kid":"ec3"`)},
		{"duplicate kty", dupJWK(`"kty":"RSA"`)},
		{"duplicate identical member", dupJWK(`"kid":"ec2"`)},
		{"duplicate private member", `{"kty":"EC","crv":"P-256","x":"` + x + `","y":"` + y + `","d":"AQ","d":"AQ"}`},
		{"duplicate member, unknown kty", `{"kty":"` + kty + `","kty":"` + kty + `"}`},
	}
	for _, tc := range tests {
		// The position of a key must not matter, in particular a key left out
		// at the start must not stop the keys after it from being read.
		for _, order := range []struct{ name, data string }{
			{"first", `{"keys":[` + tc.key + `,` + ecJWK + `]}`},
			{"last", `{"keys":[` + ecJWK + `,` + tc.key + `]}`},
		} {
			t.Run(tc.name+"/"+order.name, func(t *testing.T) {
				set, err := ParseJSONWebKeySet([]byte(order.data), nil)
				if err != nil {
					t.Fatal(err)
				}
				if len(set.Keys) != 1 || set.Keys[0].KeyID != "ec1" {
					t.Errorf("expected only the EC key, got %+v", set.Keys)
				}
			})
		}
	}
}

// A key whose "alg" go-jose doesn't know is kept if its key material can be
// decoded. Which algorithms a token may use is up to the caller of ParseSigned.
func TestParseJSONWebKeySetKeepsKeysWithUnknownAlg(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ed, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	alg := unknownValue("alg")

	for name, key := range map[string]JSONWebKey{
		"RSA":                     {Key: &rsaKey.PublicKey, KeyID: "k", Algorithm: alg},
		"EC":                      {Key: &ec.PublicKey, KeyID: "k", Algorithm: alg},
		"OKP":                     {Key: ed, KeyID: "k", Algorithm: alg},
		"EC, fully specified alg": {Key: &ec.PublicKey, KeyID: "k", Algorithm: "ESP256"},
	} {
		t.Run(name, func(t *testing.T) {
			data := `{"keys":[` + marshalJWKForTest(t, key) + `]}`
			set, err := ParseJSONWebKeySet([]byte(data), nil)
			if err != nil {
				t.Fatal(err)
			}
			if len(set.Keys) != 1 || set.Keys[0].Algorithm != key.Algorithm {
				t.Errorf("expected the key with alg %q, got %+v", key.Algorithm, set.Keys)
			}
		})
	}
}

func TestParseJSONWebKeySetErrors(t *testing.T) {
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	privateEC := marshalJWKForTest(t, JSONWebKey{Key: ec})
	skipped := `{"kty":"` + unknownValue("kty") + `"}`

	tests := []struct {
		name string
		data string
	}{
		{"missing keys", `{}`},
		{"null keys", `{"keys":null}`},
		{"keys not an array", `{"keys":{}}`},
		{"not an object", `[]`},
		{"not json", `{"keys":`},
		{"duplicate keys", `{"keys":[],"keys":[]}`},
		{"duplicate member in the set", `{"keys":[],"other":1,"other":2}`},
		{"data after the set", `{"keys":[]} {}`},
		{"key not an object", `{"keys":[1]}`},
		{"key is a string", `{"keys":["EC"]}`},
		{"key is null", `{"keys":[null]}`},
		{"private EC key", `{"keys":[` + privateEC + `]}`},
		{"private key after a skipped key", `{"keys":[` + skipped + `,` + privateEC + `]}`},
		{"invalid private EC key", `{"keys":[{"kty":"EC","crv":"P-256","x":"AQ","y":"AQ","d":"AQ"}]}`},
		{"oct key", `{"keys":[{"kty":"oct","k":"AAAA"}]}`},
		{"private key with an unknown alg", `{"keys":[{"kty":"OKP","crv":"Ed25519","alg":"` + unknownValue("alg") + `","x":"AQ","d":"AQ"}]}`},
		{"AKP private key", `{"keys":[{"kty":"AKP","alg":"ML-DSA-44","pub":"AQ","priv":"AQ"}]}`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			set, err := ParseJSONWebKeySet([]byte(tc.data), nil)
			if err == nil {
				t.Fatalf("expected an error, got set %+v", set)
			}
			if set != nil {
				t.Errorf("expected nil set on error, got %v", set)
			}
		})
	}
}

func TestParseJSONWebKeySetEmpty(t *testing.T) {
	for _, data := range []string{`{"keys":[]}`, `{"keys":[],"other":1}`} {
		set, err := ParseJSONWebKeySet([]byte(data), nil)
		if err != nil {
			t.Fatalf("%s: %v", data, err)
		}
		if len(set.Keys) != 0 {
			t.Errorf("%s: got %d keys", data, len(set.Keys))
		}
	}
}

func TestParseJSONWebKeySetAllSkipped(t *testing.T) {
	set, err := ParseJSONWebKeySet([]byte(`{"keys":[{"kty":"A"},{"kty":"B","kid":"b"}]}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(set.Keys) != 0 {
		t.Errorf("got %d keys, want 0", len(set.Keys))
	}
}

func TestVerifyWithParsedSetContainingAKP(t *testing.T) {
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecJWK := marshalJWKForTest(t, JSONWebKey{Key: &ec.PublicKey, KeyID: "ec1", Algorithm: "ES256"})
	akpJWK := marshalJWKForTest(t, mldsaPublicJWKForTest(t, "akp1"))
	set, err := ParseJSONWebKeySet([]byte(`{"keys":[`+akpJWK+`,`+ecJWK+`]}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(set.Keys) != 2 {
		t.Fatalf("got %d keys, want 2", len(set.Keys))
	}

	signer, err := NewSigner(SigningKey{Algorithm: ES256, Key: JSONWebKey{Key: ec, KeyID: "ec1"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	obj, err := signer.Sign([]byte("payload"))
	if err != nil {
		t.Fatal(err)
	}
	compact, err := obj.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseSigned(compact, []SignatureAlgorithm{ES256})
	if err != nil {
		t.Fatal(err)
	}
	payload, err := parsed.Verify(set)
	if err != nil {
		t.Fatal(err)
	}
	if string(payload) != "payload" {
		t.Errorf("got payload %q", payload)
	}
}

func TestParseJSONWebKeySetNilAndEmptyOptions(t *testing.T) {
	data := []byte(`{"keys":[{"kty":"FUTURE"},{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}]}`)
	withNil, err := ParseJSONWebKeySet(data, nil)
	if err != nil {
		t.Fatal(err)
	}
	withEmpty, err := ParseJSONWebKeySet(data, &JSONWebKeySetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(withNil.Keys) != 1 || !reflect.DeepEqual(withNil, withEmpty) {
		t.Errorf("got %+v with nil options and %+v with empty options", withNil, withEmpty)
	}
}

func TestVerifyWithSkippedKeyFails(t *testing.T) {
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	set, err := ParseJSONWebKeySet([]byte(`{"keys":[{"kty":"FUTURE","kid":"fut1"}]}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := NewSigner(SigningKey{Algorithm: ES256, Key: JSONWebKey{Key: ec, KeyID: "fut1"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	obj, err := signer.Sign([]byte("payload"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := obj.Verify(set); !errors.Is(err, ErrJWKSKidNotFound) {
		t.Errorf("got %v, want ErrJWKSKidNotFound", err)
	}
}

func TestNewJSONWebKeySetCopiesKeys(t *testing.T) {
	in := []JSONWebKey{{KeyID: "a"}}
	set := NewJSONWebKeySet(in...)
	in[0].KeyID = "changed"
	if got := set.Keys[0].KeyID; got != "a" {
		t.Errorf("set shares the caller's slice: %q", got)
	}
}

func TestNewJSONWebKeySetEmptyRoundTrip(t *testing.T) {
	// encoding/json (v1) writes a nil slice as null, which is not a valid set.
	out, err := jsonv1.Marshal(NewJSONWebKeySet())
	if err != nil {
		t.Fatal(err)
	}
	if string(out) != `{"keys":[]}` {
		t.Errorf("got %s, want {\"keys\":[]}", out)
	}
	if _, err := ParseJSONWebKeySet(out, nil); err != nil {
		t.Fatal(err)
	}
}
