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
	"bytes"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	jose "github.com/go-jose/go-jose/v5"
	josecipher "github.com/go-jose/go-jose/v5/cipher"
)

const (
	rfcBobPrivHexX25519    = "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb"
	rfcBobPubHexX25519     = "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"
	rfcEphPrivHexX25519    = "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"
	rfcEphPubB64uX25519    = "hSDwCYkwp1R0i33ctD73Wg2_Og0mOBr066SpjqqbTmo"
	rfcSharedZHexX25519    = "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"
	rfcBobPubB64uX25519    = "3p7bfXt9wbTTW2HC7OQ1Nz-DQ8hbeGdNrfx-FG-IK08"
	plaintextFixtureX25519 = "Live long and prosper."
)

func b64uX25519(b []byte) string {
	return base64.RawURLEncoding.EncodeToString(b)
}

func unb64uX25519(t *testing.T, s string) []byte {
	t.Helper()
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		t.Fatalf("invalid base64url %q: %v", s, err)
	}
	return b
}

func mustHexX25519(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func bobPrivateX25519(t *testing.T) *ecdh.PrivateKey {
	t.Helper()
	k, err := ecdh.X25519().NewPrivateKey(mustHexX25519(t, rfcBobPrivHexX25519))
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(k.PublicKey().Bytes()) != rfcBobPubHexX25519 {
		t.Fatal("RFC 7748 recipient key does not match RFC 8037 public key")
	}
	return k
}

func ephemeralX25519(t *testing.T) *ecdh.PrivateKey {
	t.Helper()
	k, err := ecdh.X25519().NewPrivateKey(mustHexX25519(t, rfcEphPrivHexX25519))
	if err != nil {
		t.Fatal(err)
	}
	if b64uX25519(k.PublicKey().Bytes()) != rfcEphPubB64uX25519 {
		t.Fatal("RFC 8037 ephemeral key mismatch")
	}
	return k
}

func concatKDFX25519(z []byte, algID string, apu, apv []byte, size int) []byte {
	prefixed := func(b []byte) []byte {
		out := make([]byte, 4+len(b))
		binary.BigEndian.PutUint32(out, uint32(len(b)))
		copy(out[4:], b)
		return out
	}
	var other []byte
	other = append(other, prefixed([]byte(algID))...)
	other = append(other, prefixed(apu)...)
	other = append(other, prefixed(apv)...)
	bits := make([]byte, 4)
	binary.BigEndian.PutUint32(bits, uint32(size*8))
	other = append(other, bits...)
	var out []byte
	for counter := uint32(1); len(out) < size; counter++ {
		h := sha256.New()
		c := make([]byte, 4)
		binary.BigEndian.PutUint32(c, counter)
		h.Write(c)
		h.Write(z)
		h.Write(other)
		out = h.Sum(out)
	}
	return out[:size]
}

func contentKeySizeX25519(enc string) int {
	switch enc {
	case "A128GCM":
		return 16
	case "A192GCM":
		return 24
	case "A256GCM":
		return 32
	case "A128CBC-HS256":
		return 32
	case "A192CBC-HS384":
		return 48
	case "A256CBC-HS512":
		return 64
	}
	return 0
}

func wrapKeySizeX25519(alg string) int {
	switch alg {
	case "ECDH-ES+A128KW":
		return 16
	case "ECDH-ES+A192KW":
		return 24
	case "ECDH-ES+A256KW":
		return 32
	}
	return 0
}

func contentAEADX25519(t *testing.T, enc string, cek []byte) cipher.AEAD {
	t.Helper()
	if strings.Contains(enc, "GCM") {
		block, err := aes.NewCipher(cek)
		if err != nil {
			t.Fatal(err)
		}
		aead, err := cipher.NewGCM(block)
		if err != nil {
			t.Fatal(err)
		}
		return aead
	}
	aead, err := josecipher.NewCBCHMAC(cek, aes.NewCipher)
	if err != nil {
		t.Fatal(err)
	}
	return aead
}

type sealedMessageX25519 struct {
	header map[string]any
	cek    []byte
	z      []byte
}

func buildCompactX25519(t *testing.T, eph *ecdh.PrivateKey, recipient *ecdh.PublicKey, alg, enc string, extra map[string]any, epk map[string]any) (string, sealedMessageX25519) {
	t.Helper()
	z, err := eph.ECDH(recipient)
	if err != nil {
		t.Fatal(err)
	}
	if epk == nil {
		epk = map[string]any{"kty": "OKP", "crv": "X25519", "x": b64uX25519(eph.PublicKey().Bytes())}
	}
	header := map[string]any{"alg": alg, "enc": enc, "epk": epk}
	for k, v := range extra {
		header[k] = v
	}
	var apu, apv []byte
	if s, ok := header["apu"].(string); ok {
		apu = unb64uX25519(t, s)
	}
	if s, ok := header["apv"].(string); ok {
		apv = unb64uX25519(t, s)
	}
	var cek, encryptedKey []byte
	if alg == "ECDH-ES" {
		cek = concatKDFX25519(z, enc, apu, apv, contentKeySizeX25519(enc))
	} else {
		kek := concatKDFX25519(z, alg, apu, apv, wrapKeySizeX25519(alg))
		cek = bytes.Repeat([]byte{0x5a}, contentKeySizeX25519(enc))
		block, err := aes.NewCipher(kek)
		if err != nil {
			t.Fatal(err)
		}
		encryptedKey, err = josecipher.KeyWrap(block, cek)
		if err != nil {
			t.Fatal(err)
		}
	}
	rawHeader, err := json.Marshal(header)
	if err != nil {
		t.Fatal(err)
	}
	protected := b64uX25519(rawHeader)
	aead := contentAEADX25519(t, enc, cek)
	iv := bytes.Repeat([]byte{0x07}, aead.NonceSize())
	sealed := aead.Seal(nil, iv, []byte(plaintextFixtureX25519), []byte(protected))
	ct, tag := sealed[:len(sealed)-aead.Overhead()], sealed[len(sealed)-aead.Overhead():]
	compact := strings.Join([]string{protected, b64uX25519(encryptedKey), b64uX25519(iv), b64uX25519(ct), b64uX25519(tag)}, ".")
	return compact, sealedMessageX25519{header: header, cek: cek, z: z}
}

func openCompactX25519(t *testing.T, compact string, recipient *ecdh.PrivateKey) (map[string]any, []byte) {
	t.Helper()
	parts := strings.Split(compact, ".")
	if len(parts) != 5 {
		t.Fatalf("expected 5 compact parts, got %d", len(parts))
	}
	var header map[string]any
	if err := json.Unmarshal(unb64uX25519(t, parts[0]), &header); err != nil {
		t.Fatalf("protected header is not JSON: %v", err)
	}
	epk, ok := header["epk"].(map[string]any)
	if !ok {
		t.Fatalf("protected header has no epk object: %v", header)
	}
	if epk["kty"] != "OKP" || epk["crv"] != "X25519" {
		t.Fatalf("epk must be an OKP X25519 key, got %v", epk)
	}
	if _, private := epk["d"]; private {
		t.Fatalf("epk must not carry private key material: %v", epk)
	}
	xs, _ := epk["x"].(string)
	ephPub, err := ecdh.X25519().NewPublicKey(unb64uX25519(t, xs))
	if err != nil {
		t.Fatalf("epk x is not an X25519 public key: %v", err)
	}
	z, err := recipient.ECDH(ephPub)
	if err != nil {
		t.Fatal(err)
	}
	var apu, apv []byte
	if s, ok := header["apu"].(string); ok {
		apu = unb64uX25519(t, s)
	}
	if s, ok := header["apv"].(string); ok {
		apv = unb64uX25519(t, s)
	}
	alg, _ := header["alg"].(string)
	enc, _ := header["enc"].(string)
	var cek []byte
	if alg == "ECDH-ES" {
		if parts[1] != "" {
			t.Fatalf("direct key agreement must not carry an encrypted key")
		}
		cek = concatKDFX25519(z, enc, apu, apv, contentKeySizeX25519(enc))
	} else {
		kek := concatKDFX25519(z, alg, apu, apv, wrapKeySizeX25519(alg))
		block, err := aes.NewCipher(kek)
		if err != nil {
			t.Fatal(err)
		}
		cek, err = josecipher.KeyUnwrap(block, unb64uX25519(t, parts[1]))
		if err != nil {
			t.Fatalf("content key does not unwrap with the RFC 8037 key agreement: %v", err)
		}
	}
	aead := contentAEADX25519(t, enc, cek)
	sealed := append(unb64uX25519(t, parts[3]), unb64uX25519(t, parts[4])...)
	pt, err := aead.Open(nil, unb64uX25519(t, parts[2]), sealed, []byte(parts[0]))
	if err != nil {
		t.Fatalf("ciphertext does not open with the RFC 8037 key agreement: %v", err)
	}
	return header, pt
}

func encryptCompactX25519(t *testing.T, enc jose.ContentEncryption, rcpt jose.Recipient, opts *jose.EncrypterOptions) string {
	t.Helper()
	encrypter, err := jose.NewEncrypter(enc, rcpt, opts)
	if err != nil {
		t.Fatalf("NewEncrypter(%s, %s) failed: %v", enc, rcpt.Algorithm, err)
	}
	obj, err := encrypter.Encrypt([]byte(plaintextFixtureX25519))
	if err != nil {
		t.Fatalf("Encrypt failed: %v", err)
	}
	compact, err := obj.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}
	return compact
}

func decryptCompactX25519(compact string, alg jose.KeyAlgorithm, enc jose.ContentEncryption, key any) (out []byte, err error) {
	defer func() {
		if r := recover(); r != nil {
			out, err = nil, fmt.Errorf("panic: %v", r)
		}
	}()
	obj, err := jose.ParseEncryptedCompact(compact, []jose.KeyAlgorithm{alg}, []jose.ContentEncryption{enc})
	if err != nil {
		return nil, err
	}
	return obj.Decrypt(key)
}

func checkEncryptOpensX25519(t *testing.T, alg jose.KeyAlgorithm, enc jose.ContentEncryption) {
	bob := bobPrivateX25519(t)
	compact := encryptCompactX25519(t, enc, jose.Recipient{Algorithm: alg, Key: bob.PublicKey()}, nil)
	header, pt := openCompactX25519(t, compact, bob)
	if header["alg"] != string(alg) || header["enc"] != string(enc) {
		t.Fatalf("unexpected header %v", header)
	}
	if string(pt) != plaintextFixtureX25519 {
		t.Fatalf("plaintext mismatch: %q", pt)
	}
}

func TestX25519EncryptDirectA128GCMFollowsRFC8037(t *testing.T) {
	checkEncryptOpensX25519(t, jose.ECDH_ES, jose.A128GCM)
}

func TestX25519EncryptDirectA256GCMFollowsRFC8037(t *testing.T) {
	checkEncryptOpensX25519(t, jose.ECDH_ES, jose.A256GCM)
}

func TestX25519EncryptDirectA128CBCHS256FollowsRFC8037(t *testing.T) {
	checkEncryptOpensX25519(t, jose.ECDH_ES, jose.A128CBC_HS256)
}

func TestX25519EncryptKeyWrapA128KWFollowsRFC8037(t *testing.T) {
	checkEncryptOpensX25519(t, jose.ECDH_ES_A128KW, jose.A128GCM)
}

func TestX25519EncryptKeyWrapA192KWFollowsRFC8037(t *testing.T) {
	checkEncryptOpensX25519(t, jose.ECDH_ES_A192KW, jose.A256GCM)
}

func TestX25519EncryptKeyWrapA256KWFollowsRFC8037(t *testing.T) {
	checkEncryptOpensX25519(t, jose.ECDH_ES_A256KW, jose.A256CBC_HS512)
}

func TestX25519EncryptUsesFreshEphemeralKeyPerMessage(t *testing.T) {
	bob := bobPrivateX25519(t)
	seen := map[string]bool{}
	for i := 0; i < 3; i++ {
		compact := encryptCompactX25519(t, jose.A128GCM, jose.Recipient{Algorithm: jose.ECDH_ES_A128KW, Key: bob.PublicKey()}, nil)
		header, _ := openCompactX25519(t, compact, bob)
		x := header["epk"].(map[string]any)["x"].(string)
		if seen[x] {
			t.Fatalf("ephemeral key %s reused across messages", x)
		}
		seen[x] = true
	}
}

func TestX25519EncryptRoundTripsThroughJSONWebKeys(t *testing.T) {
	bob := bobPrivateX25519(t)
	pub := &jose.JSONWebKey{Key: bob.PublicKey(), KeyID: "Bob"}
	compact := encryptCompactX25519(t, jose.A128GCM, jose.Recipient{Algorithm: jose.ECDH_ES_A128KW, Key: pub}, nil)
	header, _ := openCompactX25519(t, compact, bob)
	if header["kid"] != "Bob" {
		t.Fatalf("kid header missing, got %v", header)
	}
	set := jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: bob, KeyID: "Bob"}}}
	out, err := decryptCompactX25519(compact, jose.ECDH_ES_A128KW, jose.A128GCM, set)
	if err != nil || string(out) != plaintextFixtureX25519 {
		t.Fatalf("decrypt through key set: %q, %v", out, err)
	}
}

func TestX25519MultiRecipientEncryptionDecryptsForX25519Recipient(t *testing.T) {
	bob := bobPrivateX25519(t)
	shared := bytes.Repeat([]byte{0x11}, 16)
	encrypter, err := jose.NewMultiEncrypter(jose.A128GCM, []jose.Recipient{
		{Algorithm: jose.A128KW, Key: shared},
		{Algorithm: jose.ECDH_ES_A256KW, Key: bob.PublicKey()},
	}, nil)
	if err != nil {
		t.Fatalf("NewMultiEncrypter: %v", err)
	}
	obj, err := encrypter.Encrypt([]byte(plaintextFixtureX25519))
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	serialized := obj.FullSerialize()
	parsed, err := jose.ParseEncryptedJSON(serialized, []jose.KeyAlgorithm{jose.A128KW, jose.ECDH_ES_A256KW}, []jose.ContentEncryption{jose.A128GCM})
	if err != nil {
		t.Fatal(err)
	}
	index, hdr, out, err := parsed.DecryptMulti(bob)
	if err != nil {
		t.Fatalf("DecryptMulti with X25519 key: %v", err)
	}
	if index != 1 || hdr.Algorithm != string(jose.ECDH_ES_A256KW) || string(out) != plaintextFixtureX25519 {
		t.Fatalf("unexpected result index=%d alg=%s out=%q", index, hdr.Algorithm, out)
	}
	var doc struct {
		Recipients []struct {
			Header map[string]any `json:"header"`
		} `json:"recipients"`
	}
	if err := json.Unmarshal([]byte(serialized), &doc); err != nil || len(doc.Recipients) != 2 {
		t.Fatalf("unexpected JSON serialization: %v", err)
	}
	epk, _ := doc.Recipients[1].Header["epk"].(map[string]any)
	if epk["kty"] != "OKP" || epk["crv"] != "X25519" {
		t.Fatalf("X25519 recipient header must carry an OKP X25519 epk, got %v", doc.Recipients[1].Header)
	}
}

func TestX25519EncryptRejectsNonX25519ECDHKeys(t *testing.T) {
	bob := bobPrivateX25519(t)
	if _, err := jose.NewEncrypter(jose.A128GCM, jose.Recipient{Algorithm: jose.ECDH_ES, Key: bob.PublicKey()}, nil); err != nil {
		t.Fatalf("X25519 key must be accepted: %v", err)
	}
	p256, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, alg := range []jose.KeyAlgorithm{jose.ECDH_ES, jose.ECDH_ES_A128KW} {
		if _, err := jose.NewEncrypter(jose.A128GCM, jose.Recipient{Algorithm: alg, Key: p256.PublicKey()}, nil); err == nil {
			t.Fatalf("%s to a P-256 crypto/ecdh key must be rejected", alg)
		}
	}
}

func TestX25519DecryptRFC8037KeyWrapExample(t *testing.T) {
	bob := bobPrivateX25519(t)
	compact, msg := buildCompactX25519(t, ephemeralX25519(t), bob.PublicKey(), "ECDH-ES+A128KW", "A128GCM", map[string]any{"kid": "Bob"}, nil)
	if hex.EncodeToString(msg.z) != rfcSharedZHexX25519 {
		t.Fatalf("shared secret differs from RFC 8037: %x", msg.z)
	}
	out, err := decryptCompactX25519(compact, jose.ECDH_ES_A128KW, jose.A128GCM, bob)
	if err != nil || string(out) != plaintextFixtureX25519 {
		t.Fatalf("decrypt: %q, %v", out, err)
	}
}

func TestX25519DecryptDirectA128GCM(t *testing.T) {
	bob := bobPrivateX25519(t)
	compact, _ := buildCompactX25519(t, ephemeralX25519(t), bob.PublicKey(), "ECDH-ES", "A128GCM", nil, nil)
	out, err := decryptCompactX25519(compact, jose.ECDH_ES, jose.A128GCM, bob)
	if err != nil || string(out) != plaintextFixtureX25519 {
		t.Fatalf("decrypt: %q, %v", out, err)
	}
}

func TestX25519DecryptDirectA256CBCHS512(t *testing.T) {
	bob := bobPrivateX25519(t)
	compact, _ := buildCompactX25519(t, ephemeralX25519(t), bob.PublicKey(), "ECDH-ES", "A256CBC-HS512", nil, nil)
	out, err := decryptCompactX25519(compact, jose.ECDH_ES, jose.A256CBC_HS512, bob)
	if err != nil || string(out) != plaintextFixtureX25519 {
		t.Fatalf("decrypt: %q, %v", out, err)
	}
}

func TestX25519DecryptKeyWrapA192KW(t *testing.T) {
	bob := bobPrivateX25519(t)
	compact, _ := buildCompactX25519(t, ephemeralX25519(t), bob.PublicKey(), "ECDH-ES+A192KW", "A192GCM", nil, nil)
	out, err := decryptCompactX25519(compact, jose.ECDH_ES_A192KW, jose.A192GCM, bob)
	if err != nil || string(out) != plaintextFixtureX25519 {
		t.Fatalf("decrypt: %q, %v", out, err)
	}
}

func TestX25519DecryptFeedsPartyInfoIntoKeyDerivation(t *testing.T) {
	bob := bobPrivateX25519(t)
	extra := map[string]any{"apu": b64uX25519([]byte("Alice")), "apv": b64uX25519([]byte("Bob"))}
	for _, tc := range []struct {
		alg jose.KeyAlgorithm
		enc jose.ContentEncryption
	}{{jose.ECDH_ES, jose.A256GCM}, {jose.ECDH_ES_A256KW, jose.A128GCM}} {
		compact, _ := buildCompactX25519(t, ephemeralX25519(t), bob.PublicKey(), string(tc.alg), string(tc.enc), extra, nil)
		out, err := decryptCompactX25519(compact, tc.alg, tc.enc, bob)
		if err != nil || string(out) != plaintextFixtureX25519 {
			t.Fatalf("%s with apu/apv: %q, %v", tc.alg, out, err)
		}
	}
}

func TestX25519DecryptWithPrivateJSONWebKey(t *testing.T) {
	bob := bobPrivateX25519(t)
	raw := fmt.Sprintf(`{"kty":"OKP","crv":"X25519","kid":"Bob","x":%q,"d":%q}`, rfcBobPubB64uX25519, b64uX25519(mustHexX25519(t, rfcBobPrivHexX25519)))
	var jwk jose.JSONWebKey
	if err := jwk.UnmarshalJSON([]byte(raw)); err != nil {
		t.Fatalf("private X25519 JWK must parse: %v", err)
	}
	compact, _ := buildCompactX25519(t, ephemeralX25519(t), bob.PublicKey(), "ECDH-ES+A128KW", "A128GCM", nil, nil)
	out, err := decryptCompactX25519(compact, jose.ECDH_ES_A128KW, jose.A128GCM, &jwk)
	if err != nil || string(out) != plaintextFixtureX25519 {
		t.Fatalf("decrypt with *JSONWebKey: %q, %v", out, err)
	}
}

func TestX25519DecryptRejectsLowOrderEphemeralKeys(t *testing.T) {
	bob := bobPrivateX25519(t)
	good, _ := buildCompactX25519(t, ephemeralX25519(t), bob.PublicKey(), "ECDH-ES+A128KW", "A128GCM", nil, nil)
	if out, err := decryptCompactX25519(good, jose.ECDH_ES_A128KW, jose.A128GCM, bob); err != nil || string(out) != plaintextFixtureX25519 {
		t.Fatalf("well-formed message must decrypt: %q, %v", out, err)
	}
	for _, low := range [][]byte{make([]byte, 32), append([]byte{1}, make([]byte, 31)...)} {
		parts := strings.Split(good, ".")
		var header map[string]any
		if err := json.Unmarshal(unb64uX25519(t, parts[0]), &header); err != nil {
			t.Fatal(err)
		}
		header["epk"] = map[string]any{"kty": "OKP", "crv": "X25519", "x": b64uX25519(low)}
		raw, _ := json.Marshal(header)
		parts[0] = b64uX25519(raw)
		forged := strings.Join(parts, ".")
		if out, err := decryptCompactX25519(forged, jose.ECDH_ES_A128KW, jose.A128GCM, bob); err == nil || strings.HasPrefix(err.Error(), "panic") {
			t.Fatalf("low-order epk %x must fail with an error, got %q, %v", low, out, err)
		}
	}
}

func TestX25519DecryptRejectsEphemeralKeyOnAnotherCurve(t *testing.T) {
	bob := bobPrivateX25519(t)
	good, _ := buildCompactX25519(t, ephemeralX25519(t), bob.PublicKey(), "ECDH-ES", "A128GCM", nil, nil)
	if out, err := decryptCompactX25519(good, jose.ECDH_ES, jose.A128GCM, bob); err != nil || string(out) != plaintextFixtureX25519 {
		t.Fatalf("well-formed message must decrypt: %q, %v", out, err)
	}
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecJWK, err := json.Marshal(jose.JSONWebKey{Key: &ec.PublicKey})
	if err != nil {
		t.Fatal(err)
	}
	var ecEPK map[string]any
	if err := json.Unmarshal(ecJWK, &ecEPK); err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(good, ".")
	var header map[string]any
	if err := json.Unmarshal(unb64uX25519(t, parts[0]), &header); err != nil {
		t.Fatal(err)
	}
	header["epk"] = ecEPK
	raw, _ := json.Marshal(header)
	parts[0] = b64uX25519(raw)
	if out, err := decryptCompactX25519(strings.Join(parts, "."), jose.ECDH_ES, jose.A128GCM, bob); err == nil || strings.HasPrefix(err.Error(), "panic") {
		t.Fatalf("P-256 epk with an X25519 key must fail with an error, got %q, %v", out, err)
	}
	ecPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if out, err := decryptCompactX25519(good, jose.ECDH_ES, jose.A128GCM, ecPriv); err == nil || strings.HasPrefix(err.Error(), "panic") {
		t.Fatalf("X25519 epk with a P-256 key must fail with an error, got %q, %v", out, err)
	}
}

func TestX25519DecryptFailsForAnotherRecipient(t *testing.T) {
	bob := bobPrivateX25519(t)
	compact, _ := buildCompactX25519(t, ephemeralX25519(t), bob.PublicKey(), "ECDH-ES+A128KW", "A128GCM", nil, nil)
	if out, err := decryptCompactX25519(compact, jose.ECDH_ES_A128KW, jose.A128GCM, bob); err != nil || string(out) != plaintextFixtureX25519 {
		t.Fatalf("intended recipient must decrypt: %q, %v", out, err)
	}
	other, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if out, err := decryptCompactX25519(compact, jose.ECDH_ES_A128KW, jose.A128GCM, other); err == nil || strings.HasPrefix(err.Error(), "panic") {
		t.Fatalf("another X25519 key must not decrypt, got %q, %v", out, err)
	}
}

func TestX25519JSONWebKeyParsesPublicKey(t *testing.T) {
	var jwk jose.JSONWebKey
	if err := jwk.UnmarshalJSON([]byte(`{"kty":"OKP","crv":"X25519","kid":"Bob","x":"` + rfcBobPubB64uX25519 + `"}`)); err != nil {
		t.Fatalf("public X25519 JWK must parse: %v", err)
	}
	pub, ok := jwk.Key.(*ecdh.PublicKey)
	if !ok {
		t.Fatalf("expected *ecdh.PublicKey, got %T", jwk.Key)
	}
	if pub.Curve() != ecdh.X25519() || hex.EncodeToString(pub.Bytes()) != rfcBobPubHexX25519 {
		t.Fatalf("wrong public key %x", pub.Bytes())
	}
	if jwk.KeyID != "Bob" || !jwk.IsPublic() || !jwk.Valid() {
		t.Fatalf("kid=%q public=%v valid=%v", jwk.KeyID, jwk.IsPublic(), jwk.Valid())
	}
}

func TestX25519JSONWebKeyParsesPrivateKeyAndDerivesPublic(t *testing.T) {
	d := b64uX25519(mustHexX25519(t, rfcBobPrivHexX25519))
	var jwk jose.JSONWebKey
	if err := jwk.UnmarshalJSON([]byte(`{"kty":"OKP","crv":"X25519","x":"` + rfcBobPubB64uX25519 + `","d":"` + d + `"}`)); err != nil {
		t.Fatalf("private X25519 JWK must parse: %v", err)
	}
	priv, ok := jwk.Key.(*ecdh.PrivateKey)
	if !ok {
		t.Fatalf("expected *ecdh.PrivateKey, got %T", jwk.Key)
	}
	if hex.EncodeToString(priv.Bytes()) != rfcBobPrivHexX25519 || jwk.IsPublic() || !jwk.Valid() {
		t.Fatalf("private=%x public=%v valid=%v", priv.Bytes(), jwk.IsPublic(), jwk.Valid())
	}
	pub := jwk.Public()
	pk, ok := pub.Key.(*ecdh.PublicKey)
	if !ok || hex.EncodeToString(pk.Bytes()) != rfcBobPubHexX25519 || !pub.IsPublic() {
		t.Fatalf("Public() must return the X25519 public key, got %T", pub.Key)
	}
}

func TestX25519JSONWebKeyRejectsMismatchedOrMalformedKeys(t *testing.T) {
	d := b64uX25519(mustHexX25519(t, rfcBobPrivHexX25519))
	var ok jose.JSONWebKey
	if err := ok.UnmarshalJSON([]byte(`{"kty":"OKP","crv":"X25519","x":"` + rfcBobPubB64uX25519 + `","d":"` + d + `"}`)); err != nil {
		t.Fatalf("matching x and d must parse: %v", err)
	}
	for name, raw := range map[string]string{
		"x does not match d": `{"kty":"OKP","crv":"X25519","x":"` + rfcEphPubB64uX25519 + `","d":"` + d + `"}`,
		"short x":            `{"kty":"OKP","crv":"X25519","x":"` + b64uX25519(make([]byte, 31)) + `"}`,
		"missing x":          `{"kty":"OKP","crv":"X25519","d":"` + d + `"}`,
	} {
		var jwk jose.JSONWebKey
		if err := jwk.UnmarshalJSON([]byte(raw)); err == nil {
			t.Fatalf("%s: expected an error, got key %T", name, jwk.Key)
		}
	}
}

func TestX25519JSONWebKeyMarshalsPublicAndPrivate(t *testing.T) {
	bob := bobPrivateX25519(t)
	pubJSON, err := json.Marshal(jose.JSONWebKey{Key: bob.PublicKey(), KeyID: "Bob"})
	if err != nil {
		t.Fatalf("marshal public: %v", err)
	}
	var pub map[string]any
	if err := json.Unmarshal(pubJSON, &pub); err != nil {
		t.Fatal(err)
	}
	if pub["kty"] != "OKP" || pub["crv"] != "X25519" || pub["x"] != rfcBobPubB64uX25519 || pub["kid"] != "Bob" {
		t.Fatalf("unexpected public JWK %s", pubJSON)
	}
	if _, has := pub["d"]; has {
		t.Fatalf("public JWK must not carry d: %s", pubJSON)
	}
	privJSON, err := json.Marshal(jose.JSONWebKey{Key: bob})
	if err != nil {
		t.Fatalf("marshal private: %v", err)
	}
	var priv map[string]any
	if err := json.Unmarshal(privJSON, &priv); err != nil {
		t.Fatal(err)
	}
	if priv["kty"] != "OKP" || priv["crv"] != "X25519" || priv["x"] != rfcBobPubB64uX25519 || priv["d"] != b64uX25519(mustHexX25519(t, rfcBobPrivHexX25519)) {
		t.Fatalf("unexpected private JWK %s", privJSON)
	}
	var back jose.JSONWebKey
	if err := back.UnmarshalJSON(privJSON); err != nil {
		t.Fatalf("private JWK must round trip: %v", err)
	}
	if k, ok := back.Key.(*ecdh.PrivateKey); !ok || !k.Equal(bob) {
		t.Fatalf("round trip lost the key: %T", back.Key)
	}
}

func TestX25519JSONWebKeyThumbprintFollowsRFC7638(t *testing.T) {
	bob := bobPrivateX25519(t)
	sum := sha256.Sum256([]byte(`{"crv":"X25519","kty":"OKP","x":"` + rfcBobPubB64uX25519 + `"}`))
	for _, key := range []any{bob.PublicKey(), bob} {
		jwk := jose.JSONWebKey{Key: key}
		got, err := jwk.Thumbprint(crypto.SHA256)
		if err != nil {
			t.Fatalf("thumbprint of %T: %v", key, err)
		}
		if !bytes.Equal(got, sum[:]) {
			t.Fatalf("thumbprint of %T = %x, want %x", key, got, sum)
		}
	}
}

func TestX25519EpkHeaderRejectsPrivateMaterial(t *testing.T) {
	bob := bobPrivateX25519(t)
	eph := ephemeralX25519(t)
	good, _ := buildCompactX25519(t, eph, bob.PublicKey(), "ECDH-ES", "A128GCM", nil, nil)
	if out, err := decryptCompactX25519(good, jose.ECDH_ES, jose.A128GCM, bob); err != nil || string(out) != plaintextFixtureX25519 {
		t.Fatalf("well-formed message must decrypt: %q, %v", out, err)
	}
	leaky := map[string]any{"kty": "OKP", "crv": "X25519", "x": rfcEphPubB64uX25519, "d": b64uX25519(eph.Bytes())}
	compact, _ := buildCompactX25519(t, eph, bob.PublicKey(), "ECDH-ES", "A128GCM", nil, leaky)
	if out, err := decryptCompactX25519(compact, jose.ECDH_ES, jose.A128GCM, bob); err == nil {
		t.Fatalf("epk with d must be rejected, got %q", out)
	}
}
