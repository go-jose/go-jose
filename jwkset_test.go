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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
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

func TestParseJSONWebKeySetUnknownAKPAlgorithm(t *testing.T) {
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecJWK := marshalJWKForTest(t, JSONWebKey{Key: &ec.PublicKey, KeyID: "ec1", Algorithm: "ES256"})
	// An AKP key for an algorithm go-jose doesn't know about, such as one from a
	// future specification, is skipped like any other unsupported key.
	slh := `{"kty":"AKP","alg":"SLH-DSA-SHA2-128s","kid":"slh","pub":"AQ"}`
	data := `{"keys":[` + ecJWK + `,` + slh + `]}`

	set, err := ParseJSONWebKeySet([]byte(data), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(set.Keys) != 1 || set.Keys[0].KeyID != "ec1" {
		t.Errorf("unexpected keys: %+v", set.Keys)
	}
}

func TestParseJSONWebKeySetErrors(t *testing.T) {
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	privateEC := marshalJWKForTest(t, JSONWebKey{Key: ec})
	akp := mldsaPublicJWKForTest(t, "akp")
	badAKP := fmt.Sprintf(`{"kty":"AKP","alg":%q,"pub":"AQ"}`, akp.Algorithm)

	tests := []struct {
		name string
		data string
	}{
		{"missing keys", `{}`},
		{"null keys", `{"keys":null}`},
		{"keys not an array", `{"keys":{}}`},
		{"not an object", `[]`},
		{"not json", `{"keys":`},
		{"key not an object", `{"keys":[1]}`},
		{"kty not a string", `{"keys":[{"kty":1}]}`},
		{"missing kty", `{"keys":[{"kid":"a"}]}`},
		{"malformed EC", `{"keys":[{"kty":"EC","crv":"P-256","x":"AQ","y":"AQ"}]}`},
		{"malformed AKP", `{"keys":[` + badAKP + `]}`},
		{"private EC key", `{"keys":[` + privateEC + `]}`},
		{"oct key", `{"keys":[{"kty":"oct","k":"AAAA"}]}`},
		{"error after a skipped key", `{"keys":[{"kty":"FUTURE"},{"kty":"EC","crv":"P-256","x":"AQ","y":"AQ"}]}`},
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
