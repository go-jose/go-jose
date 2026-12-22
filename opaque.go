/*-
 * Copyright 2018 Square Inc.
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
	"crypto/rsa"
	"fmt"
	"slices"
)

// OpaqueSigner is an interface that supports signing payloads with opaque
// private key(s). Private key operations performed by implementers may, for
// example, occur in a hardware module. An OpaqueSigner may rotate signing keys
// transparently to the user of this interface.
type OpaqueSigner interface {
	// Public returns the public key of the current signing key.
	Public() *JSONWebKey
	// Algs returns a list of supported signing algorithms.
	Algs() []SignatureAlgorithm
	// SignPayload signs a payload with the current signing key using the given
	// algorithm.
	SignPayload(payload []byte, alg SignatureAlgorithm) ([]byte, error)
}

type opaqueSigner struct {
	signer OpaqueSigner
}

func newOpaqueSigner(alg SignatureAlgorithm, signer OpaqueSigner) (recipientSigInfo, error) {
	var algSupported bool
	if slices.Contains(signer.Algs(), alg) {
		algSupported = true
	}
	if !algSupported {
		return recipientSigInfo{}, ErrUnsupportedAlgorithm
	}

	if pk := signer.Public(); pk != nil && isKnownPrivateKeyType(pk.Key) {
		return recipientSigInfo{}, ErrNotPublic
	}

	return recipientSigInfo{
		sigAlg:    alg,
		publicKey: signer.Public,
		signer: &opaqueSigner{
			signer: signer,
		},
	}, nil
}

// isKnownPrivateKeyType reports whether key is a private key of one of the
// supported signing algorithms. Other key types are allowed, since an
// OpaqueSigner may use a key type that go-jose does not know about.
func isKnownPrivateKeyType(key any) bool {
	switch key.(type) {
	case *ecdsa.PrivateKey, *rsa.PrivateKey, ed25519.PrivateKey:
		return true
	default:
		_, ok := mldsaPublicOf(key)
		return ok
	}
}

func (o *opaqueSigner) signPayload(payload []byte, alg SignatureAlgorithm) (Signature, error) {
	out, err := o.signer.SignPayload(payload, alg)
	if err != nil {
		return Signature{}, err
	}

	return Signature{
		Signature: out,
		protected: &rawHeader{},
	}, nil
}

// OpaqueVerifier is an interface that supports verifying payloads with opaque
// public key(s). An OpaqueSigner may rotate signing keys transparently to the
// user of this interface.
type OpaqueVerifier interface {
	VerifyPayload(payload []byte, signature []byte, alg SignatureAlgorithm) error
}

type opaqueVerifier struct {
	verifier OpaqueVerifier
}

func (o *opaqueVerifier) verifyPayload(payload []byte, signature []byte, alg SignatureAlgorithm) error {
	return o.verifier.VerifyPayload(payload, signature, alg)
}

// OpaqueKeyEncrypter is an interface that supports encrypting keys with an opaque key.
// It cannot be used with [DIRECT] or [ECDH_ES]: they send no encrypted key,
// the CEK is the shared key or derived from it.
type OpaqueKeyEncrypter interface {
	// KeyID returns the kid
	KeyID() string
	// Algs returns a list of supported key encryption algorithms.
	Algs() []KeyAlgorithm
	// EncryptKey returns the encrypted cek and header parameters such as
	// "iv"; a []byte value is base64url-encoded. Returning "alg", "enc",
	// "zip", "crit", "kid", an ExtraHeaders key or a non-public JSONWebKey
	// is an error, as is returning "p2c" or "p2s" for PBES2, which go-jose
	// writes itself.
	EncryptKey(cek []byte, alg KeyAlgorithm, opts OpaqueKeyEncryptOptions) (encryptedKey []byte, header map[HeaderKey]any, err error)
}

// OpaqueKeyEncryptOptions holds the parameters passed to
// [OpaqueKeyEncrypter.EncryptKey].
type OpaqueKeyEncryptOptions struct {
	ContentEncryption ContentEncryption
	PBES2Count        int
	// PBES2Salt is the "p2s" salt input; the PBKDF2 salt is
	// UTF8(alg) || 0x00 || PBES2Salt (RFC 7518 section 4.8.1.1).
	PBES2Salt []byte
}

type opaqueKeyEncrypter struct {
	encrypter    OpaqueKeyEncrypter
	opts         OpaqueKeyEncryptOptions
	extraHeaders map[HeaderKey]any
}

func newOpaqueKeyEncrypter(alg KeyAlgorithm, encrypter OpaqueKeyEncrypter) (recipientKeyInfo, error) {
	var algSupported bool
	if slices.Contains(encrypter.Algs(), alg) {
		algSupported = true
	}
	if !algSupported {
		return recipientKeyInfo{}, ErrUnsupportedAlgorithm
	}

	return recipientKeyInfo{
		keyID:  encrypter.KeyID(),
		keyAlg: alg,
		keyEncrypter: &opaqueKeyEncrypter{
			encrypter: encrypter,
		},
	}, nil
}

func (oke *opaqueKeyEncrypter) encryptKey(cek []byte, alg KeyAlgorithm) (recipientInfo, error) {
	opts := oke.opts
	header := rawHeader{}
	switch alg {
	case PBES2_HS256_A128KW, PBES2_HS384_A192KW, PBES2_HS512_A256KW:
		var err error
		if opts.PBES2Count, opts.PBES2Salt, err = pbes2Params(opts.PBES2Count, opts.PBES2Salt); err != nil {
			return recipientInfo{}, err
		}
		if err = header.set(headerP2C, opts.PBES2Count); err != nil {
			return recipientInfo{}, err
		}
		if err = header.set(headerP2S, newBuffer(opts.PBES2Salt)); err != nil {
			return recipientInfo{}, err
		}
	}

	encryptedKey, params, err := oke.encrypter.EncryptKey(bytes.Clone(cek), alg, opts)
	if err != nil {
		return recipientInfo{}, err
	}

	for k, v := range params {
		switch _, written := header[k]; {
		case written, k == headerAlgorithm, k == headerEncryption, k == headerCompression, k == headerCritical, k == headerKeyID:
			return recipientInfo{}, fmt.Errorf("go-jose/go-jose: opaque key encrypter returned reserved header parameter %q", k)
		}
		if _, ok := oke.extraHeaders[k]; ok {
			return recipientInfo{}, fmt.Errorf("go-jose/go-jose: opaque key encrypter returned header parameter %q that is also set in ExtraHeaders", k)
		}
		switch tv := v.(type) {
		case []byte:
			v = newBuffer(tv)
		case JSONWebKey:
			v = &tv
		}
		if jwk, ok := v.(*JSONWebKey); ok && jwk != nil && !jwk.IsPublic() {
			return recipientInfo{}, fmt.Errorf("%w in opaque key encrypter header parameter %q", ErrNotPublic, k)
		}
		if err = header.set(k, v); err != nil {
			return recipientInfo{}, err
		}
	}

	return recipientInfo{
		encryptedKey: encryptedKey,
		header:       &header,
	}, nil
}

// OpaqueKeyDecrypter is an interface that supports decrypting keys with an opaque key.
type OpaqueKeyDecrypter interface {
	DecryptKey(encryptedKey []byte, header Header) ([]byte, error)
}

type opaqueKeyDecrypter struct {
	decrypter OpaqueKeyDecrypter
}

func (okd *opaqueKeyDecrypter) decryptKey(headers rawHeader, recipient *recipientInfo, generator keyGenerator) ([]byte, error) {
	mergedHeaders := rawHeader{}
	mergedHeaders.merge(&headers)
	mergedHeaders.merge(recipient.header)

	header, err := mergedHeaders.sanitized()
	if err != nil {
		return nil, err
	}

	return okd.decrypter.DecryptKey(recipient.encryptedKey, header)
}
