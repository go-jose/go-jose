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

package jose_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/go-jose/go-jose/v5"
)

var testRSAKey, _ = rsa.GenerateKey(rand.Reader, 2048)

type rsaOAEPEncrypter struct {
	pub      *rsa.PublicKey
	header   map[jose.HeaderKey]any
	opts     jose.OpaqueKeyEncryptOptions
	clearCEK bool
}

var _ jose.OpaqueKeyEncrypter = (*rsaOAEPEncrypter)(nil)

func (e *rsaOAEPEncrypter) KeyID() string { return "opaque-kid" }

func (e *rsaOAEPEncrypter) Algs() []jose.KeyAlgorithm {
	return []jose.KeyAlgorithm{jose.RSA_OAEP_256}
}

func (e *rsaOAEPEncrypter) EncryptKey(cek []byte, _ jose.KeyAlgorithm, opts jose.OpaqueKeyEncryptOptions) ([]byte, map[jose.HeaderKey]any, error) {
	e.opts = opts
	encryptedKey, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, e.pub, cek, nil)
	if e.clearCEK {
		clear(cek)
	}
	return encryptedKey, e.header, err
}

func TestOpaqueKeyEncrypterExternal(t *testing.T) {
	e := &rsaOAEPEncrypter{pub: &testRSAKey.PublicKey, header: map[jose.HeaderKey]any{"x-bin": []byte{0xfb, 0xff}}}
	encrypter, err := jose.NewEncrypter(jose.A256GCM, jose.Recipient{
		Algorithm:  jose.RSA_OAEP_256,
		Key:        e,
		PBES2Count: 7,
		PBES2Salt:  []byte("salt"),
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	obj, err := encrypter.Encrypt([]byte("foo bar"))
	if err != nil {
		t.Fatal(err)
	}
	if e.opts.ContentEncryption != jose.A256GCM || e.opts.PBES2Count != 0 || e.opts.PBES2Salt != nil {
		t.Errorf("unexpected options passed to EncryptKey: %+v", e.opts)
	}

	compact, err := obj.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := jose.ParseEncrypted(compact, []jose.KeyAlgorithm{jose.RSA_OAEP_256}, []jose.ContentEncryption{jose.A256GCM})
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Header.KeyID != "opaque-kid" {
		t.Errorf("got kid %q, want %q", parsed.Header.KeyID, "opaque-kid")
	}
	if got := string(parsed.Header.Other["x-bin"]); got != `"-_8"` {
		t.Errorf("got x-bin %s, want base64url \"-_8\"", got)
	}
	out, err := parsed.Decrypt(testRSAKey)
	if err != nil {
		t.Fatal(err)
	}
	if string(out) != "foo bar" {
		t.Errorf("got %q, want %q", out, "foo bar")
	}
}

func TestOpaqueKeyEncrypterMultiRecipient(t *testing.T) {
	e := &rsaOAEPEncrypter{pub: &testRSAKey.PublicKey, header: map[jose.HeaderKey]any{"x-param": "value"}}
	encrypter, err := jose.NewMultiEncrypter(jose.A128GCM, []jose.Recipient{
		{Algorithm: jose.RSA_OAEP_256, Key: e},
		{Algorithm: jose.RSA_OAEP_256, Key: &testRSAKey.PublicKey},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	obj, err := encrypter.Encrypt([]byte("foo bar"))
	if err != nil {
		t.Fatal(err)
	}

	var full struct {
		Recipients []struct {
			Header map[string]any `json:"header"`
		} `json:"recipients"`
	}
	if err := json.Unmarshal([]byte(obj.FullSerialize()), &full); err != nil {
		t.Fatal(err)
	}
	if len(full.Recipients) != 2 || full.Recipients[0].Header["x-param"] != "value" || full.Recipients[1].Header["x-param"] != nil {
		t.Errorf("x-param not in the opaque recipient's header only: %+v", full.Recipients)
	}

	_, _, out, err := obj.DecryptMulti(testRSAKey)
	if err != nil {
		t.Fatal(err)
	}
	if string(out) != "foo bar" {
		t.Errorf("got %q, want %q", out, "foo bar")
	}
}

func TestOpaqueKeyEncrypterReservedHeaders(t *testing.T) {
	ecPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	opts := &jose.EncrypterOptions{ExtraHeaders: map[jose.HeaderKey]any{"x-extra": "a"}}
	headers := map[jose.HeaderKey]any{
		"alg": "b", "enc": "b", "zip": "b", "crit": "b", "kid": "b", "x-extra": "b",
		"epk":   jose.JSONWebKey{Key: ecPriv},
		"x-jwk": &jose.JSONWebKey{Key: []byte("secret")},
	}
	for k, v := range headers {
		e := &rsaOAEPEncrypter{pub: &testRSAKey.PublicKey, header: map[jose.HeaderKey]any{k: v}}
		encrypter, err := jose.NewEncrypter(jose.A128GCM, jose.Recipient{Algorithm: jose.RSA_OAEP_256, Key: e}, opts)
		if err != nil {
			t.Fatal(err)
		}
		_, err = encrypter.Encrypt([]byte("foo bar"))
		if err == nil || !strings.Contains(err.Error(), string(k)) {
			t.Errorf("header %q: got error %v, want an error naming it", k, err)
		}
		if _, isJWK := v.(jose.JSONWebKey); isJWK && !errors.Is(err, jose.ErrNotPublic) {
			t.Errorf("header %q: got error %v, want ErrNotPublic", k, err)
		}
	}
}

func TestOpaqueKeyEncrypterClearsCEK(t *testing.T) {
	e := &rsaOAEPEncrypter{pub: &testRSAKey.PublicKey, clearCEK: true}
	encrypter, err := jose.NewEncrypter(jose.A128GCM, jose.Recipient{Algorithm: jose.RSA_OAEP_256, Key: e}, nil)
	if err != nil {
		t.Fatal(err)
	}
	obj, err := encrypter.Encrypt([]byte("foo bar"))
	if err != nil {
		t.Fatal(err)
	}
	out, err := obj.Decrypt(testRSAKey)
	if err != nil || string(out) != "foo bar" {
		t.Fatalf("got %q, %v; clearing the CEK passed to EncryptKey must not affect the JWE", out, err)
	}
}
