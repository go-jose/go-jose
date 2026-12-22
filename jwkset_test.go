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
	"encoding/json/v2"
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

	keys := set.Keys()
	if len(keys) != 2 || keys[0].KeyID != "ec1" || keys[1].KeyID != "akp1" {
		t.Fatalf("unexpected keys: %+v", keys)
	}
	if _, ok := keys[1].Key.(*mldsa.PublicKey); !ok {
		t.Errorf("AKP key is %T, want *mldsa.PublicKey", keys[1].Key)
	}
}

// unknownValue returns a value that will never be registered (RFC 6963), so
// tests don't break when go-jose adds a new key type, curve or algorithm.
func unknownValue(name string) string {
	return "urn:example:go-jose:" + name
}

// fixedBytes returns n bytes of b, base64url encoded.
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

	// x and y are not a point on P-256.
	rsaN, x, y := fixedBytes(256, 0xc3), fixedBytes(32, 1), fixedBytes(32, 2)
	alg, crv, kty := unknownValue("alg"), unknownValue("crv"), unknownValue("kty")

	tests := []struct {
		name string
		key  string
	}{
		// Unknown key types.
		{"unknown kty", `{"kty":"` + kty + `","alg":"` + alg + `","x":"` + x + `"}`},
		{"unknown kty, invalid members", `{"kty":"` + kty + `","n":"!!not base64!!","x5c":["@@@"]}`},
		{"unknown kty, private members", `{"kty":"` + kty + `","d":"` + x + `","k":"` + x + `"}`},
		{"missing kty", `{"kid":"a","x":"` + x + `"}`},
		{"kty not a string", `{"kty":1}`},

		// Known key types with an unknown algorithm and invalid key material.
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

		// Not an object.
		{"number", `1`},
		{"string", `"EC"`},
		{"null", `null`},
		{"array", `[]`},
	}
	for _, tc := range tests {
		// A skipped key must not stop the keys after it from being read.
		for _, order := range []struct{ name, data string }{
			{"first", `{"keys":[` + tc.key + `,` + ecJWK + `]}`},
			{"last", `{"keys":[` + ecJWK + `,` + tc.key + `]}`},
		} {
			t.Run(tc.name+"/"+order.name, func(t *testing.T) {
				set, err := ParseJSONWebKeySet([]byte(order.data), nil)
				if err != nil {
					t.Fatal(err)
				}
				if len(set.Keys()) != 1 || set.Keys()[0].KeyID != "ec1" {
					t.Errorf("expected only the EC key, got %+v", set.Keys())
				}
			})
		}
	}
}

// A key with an unknown "alg" is kept if its key material is valid.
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
			if len(set.Keys()) != 1 || set.Keys()[0].Algorithm != key.Algorithm {
				t.Errorf("expected the key with alg %q, got %+v", key.Algorithm, set.Keys())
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
		{"duplicate member in a key", `{"keys":[{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo","kid":"a","kid":"b"}]}`},
		{"duplicate member in a key with unknown kty", `{"keys":[{"kty":"` + unknownValue("kty") + `","a":1,"a":2}]}`},
		{"null document", `null`},
		{"data after the set", `{"keys":[]} {}`},
		{"private EC key", `{"keys":[` + privateEC + `]}`},
		{"private key after a skipped key", `{"keys":[` + skipped + `,` + privateEC + `]}`},
		{"invalid private EC key", `{"keys":[{"kty":"EC","crv":"P-256","x":"AQ","y":"AQ","d":"AQ"}]}`},
		{"oct key", `{"keys":[{"kty":"oct","k":"AAAA"}]}`},
		{"private key with an unknown alg", `{"keys":[{"kty":"OKP","crv":"Ed25519","alg":"` + unknownValue("alg") + `","x":"AQ","d":"AQ"}]}`},
		{"AKP private key", `{"keys":[{"kty":"AKP","alg":"ML-DSA-44","pub":"AQ","priv":"AQ"}]}`},
		{"duplicate kid", `{"keys":[` + ed25519JWK("a") + `,` + ed25519JWK("a") + `]}`},
		{"duplicate kid, other keys between", `{"keys":[` + ed25519JWK("a") + `,` + skipped + `,` + ed25519JWK("b") + `,` + ed25519JWK("a") + `]}`},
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

func ed25519JWK(kid string) string {
	return `{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo","kid":"` + kid + `"}`
}

func TestParseJSONWebKeySetKid(t *testing.T) {
	skippedWithKid := `{"kty":"` + unknownValue("kty") + `","kid":"a"}`
	tests := []struct {
		name string
		keys string
		want int
	}{
		{"distinct kids", ed25519JWK("a") + `,` + ed25519JWK("b"), 2},
		{"no kid", ed25519JWK("") + `,` + ed25519JWK(""), 2},
		{"skipped key with the same kid", skippedWithKid + `,` + ed25519JWK("a"), 1},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			set, err := ParseJSONWebKeySet([]byte(`{"keys":[`+tc.keys+`]}`), nil)
			if err != nil {
				t.Fatal(err)
			}
			if got := len(set.Keys()); got != tc.want {
				t.Errorf("got %d keys, want %d", got, tc.want)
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
		if len(set.Keys()) != 0 {
			t.Errorf("%s: got %d keys", data, len(set.Keys()))
		}
	}
}

// A null private member is the same as an absent one.
func TestParseJSONWebKeySetNullPrivateMember(t *testing.T) {
	set, err := ParseJSONWebKeySet([]byte(`{"keys":[{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo","d":null}]}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(set.Keys()) != 1 {
		t.Errorf("got %d keys, want 1", len(set.Keys()))
	}
}

func TestParseJSONWebKeySetAllSkipped(t *testing.T) {
	set, err := ParseJSONWebKeySet([]byte(`{"keys":[{"kty":"A"},{"kty":"B","kid":"b"}]}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(set.Keys()) != 0 {
		t.Errorf("got %d keys, want 0", len(set.Keys()))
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
	if len(set.Keys()) != 2 {
		t.Fatalf("got %d keys, want 2", len(set.Keys()))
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
	if len(withNil.Keys()) != 1 || !reflect.DeepEqual(withNil, withEmpty) {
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
	if got := set.Keys()[0].KeyID; got != "a" {
		t.Errorf("set shares the caller's slice: %q", got)
	}
}

func TestMarshalJSONWebKeySetRefusesNonPublicKeys(t *testing.T) {
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub := JSONWebKey{Key: &ec.PublicKey, KeyID: "pub"}

	for name, key := range map[string]JSONWebKey{
		"private EC key": {Key: ec, KeyID: "priv"},
		"symmetric key":  {Key: []byte("0123456789abcdef"), KeyID: "sym"},
	} {
		t.Run(name, func(t *testing.T) {
			out, err := MarshalJSONWebKeySet(NewJSONWebKeySet(pub, key))
			if err == nil {
				t.Fatalf("expected an error, got %s", out)
			}
			if out != nil {
				t.Errorf("expected no output on error, got %s", out)
			}
		})
	}

	// The output of a public set is accepted by ParseJSONWebKeySet.
	out, err := MarshalJSONWebKeySet(NewJSONWebKeySet(pub))
	if err != nil {
		t.Fatal(err)
	}
	set, err := ParseJSONWebKeySet(out, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := set.Keys(); len(got) != 1 || got[0].KeyID != "pub" {
		t.Errorf("unexpected keys after a round trip: %+v", got)
	}
}

func TestNewJSONWebKeySetEmptyRoundTrip(t *testing.T) {
	out, err := MarshalJSONWebKeySet(NewJSONWebKeySet())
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

// jsonPackages are the two JSON implementations a caller may use. Most code
// still uses encoding/json (v1), so the failures must hold for both.
var jsonPackages = []struct {
	name      string
	marshal   func(any) ([]byte, error)
	unmarshal func([]byte, any) error
}{
	{"v1", jsonv1.Marshal, jsonv1.Unmarshal},
	{"v2", func(v any) ([]byte, error) { return json.Marshal(v) }, func(b []byte, v any) error { return json.Unmarshal(b, v) }},
}

func TestJSONWebKeySetEmbeddedJSONFails(t *testing.T) {
	// A type that embeds a JWK Set gets its JSON methods promoted. Without them
	// the set would be silently lost; see go-jose/go-jose#136.
	type byValue struct {
		JSONWebKeySet
		Sequence uint64 `json:"sequence,omitempty"`
	}
	type byPointer struct {
		*JSONWebKeySet
		Sequence uint64 `json:"sequence,omitempty"`
	}
	data := []byte(`{"keys":[],"sequence":7}`)
	set := NewJSONWebKeySet()

	for _, pkg := range jsonPackages {
		t.Run(pkg.name, func(t *testing.T) {
			for name, target := range map[string]any{
				"embedded by value":       &byValue{},
				"embedded by pointer":     &byPointer{JSONWebKeySet: &JSONWebKeySet{}},
				"embedded as nil pointer": &byPointer{},
			} {
				if err := pkg.unmarshal(data, target); !errors.Is(err, ErrJWKSJSONUnsupported) {
					t.Errorf("Unmarshal, %s: got %v, want ErrJWKSJSONUnsupported", name, err)
				}
			}
			for name, value := range map[string]any{
				"embedded by value":              byValue{JSONWebKeySet: *set, Sequence: 7},
				"pointer to embedded by value":   &byValue{JSONWebKeySet: *set, Sequence: 7},
				"embedded by pointer":            byPointer{JSONWebKeySet: set, Sequence: 7},
				"pointer to embedded by pointer": &byPointer{JSONWebKeySet: set, Sequence: 7},
			} {
				out, err := pkg.marshal(value)
				if !errors.Is(err, ErrJWKSJSONUnsupported) {
					t.Errorf("Marshal, %s: got %q, %v; want ErrJWKSJSONUnsupported", name, out, err)
				}
			}
		})
	}
}

func TestJSONWebKeySetDirectJSONFails(t *testing.T) {
	for _, pkg := range jsonPackages {
		t.Run(pkg.name, func(t *testing.T) {
			var set JSONWebKeySet
			if err := pkg.unmarshal([]byte(`{"keys":[]}`), &set); !errors.Is(err, ErrJWKSJSONUnsupported) {
				t.Errorf("Unmarshal: got %v, want ErrJWKSJSONUnsupported", err)
			}
			if _, err := pkg.marshal(set); !errors.Is(err, ErrJWKSJSONUnsupported) {
				t.Errorf("Marshal of value: got %v, want ErrJWKSJSONUnsupported", err)
			}
			if _, err := pkg.marshal(&set); !errors.Is(err, ErrJWKSJSONUnsupported) {
				t.Errorf("Marshal of pointer: got %v, want ErrJWKSJSONUnsupported", err)
			}
		})
	}
}
