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
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
)

// JSONWebKeySetOptions changes how [ParseJSONWebKeySet] behaves. There are no
// options yet: the type exists so that they can be added later without
// breaking compatibility. Passing nil selects the defaults.
type JSONWebKeySetOptions struct{}

// NewJSONWebKeySet returns a JWK Set containing a copy of the given keys.
func NewJSONWebKeySet(keys ...JSONWebKey) *JSONWebKeySet {
	return &JSONWebKeySet{Keys: append([]JSONWebKey{}, keys...)}
}

// knownKeyTypes are the "kty" values go-jose may be able to decode. Whether a
// particular key of such a type is supported (curve, size, Go version) is
// decided while decoding it.
var knownKeyTypes = map[string]bool{
	"EC":  true,
	"RSA": true,
	"oct": true,
	"OKP": true,
	"AKP": true,
}

// ParseJSONWebKeySet parses a JWK Set (RFC 7517, Section 5) of public keys.
// It is safe to use with untrusted input, such as a document fetched from a
// jwks_uri. opts may be nil.
//
// As RFC 7517 recommends, keys that go-jose doesn't support are left out
// instead of failing the whole set: a key with an unknown "kty" (the rest of
// it is not looked at) or one that decodes to [ErrUnsupportedKeyType]. This
// includes some incomplete keys, such as one without "crv" or an AKP key
// without "alg" or "pub", since Section 5 says to ignore keys that are missing
// required members or have values out of the supported ranges. If every key is
// left out, the result is an empty set. A token signed with a key that was
// left out fails verification with [ErrJWKSKidNotFound].
//
// Anything else is an error: input that is not an object with a "keys" array,
// a malformed key of a supported variant, or a key with private or symmetric
// material.
func ParseJSONWebKeySet(data []byte, opts *JSONWebKeySetOptions) (*JSONWebKeySet, error) {
	var doc struct {
		Keys *[]jsontext.Value `json:"keys"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("go-jose/go-jose: invalid JWK Set: %w", err)
	}
	if doc.Keys == nil {
		return nil, errors.New("go-jose/go-jose: invalid JWK Set: missing \"keys\" member")
	}

	set := &JSONWebKeySet{Keys: []JSONWebKey{}}

	for i, member := range *doc.Keys {
		// Look at kty before anything else. Decoding a whole key validates
		// members like "n" and "x5c" first, and a key of a type we don't know
		// about must not fail because of how its members are shaped.
		var head struct {
			Kty string `json:"kty"`
		}
		if err := json.Unmarshal(member, &head); err != nil {
			return nil, fmt.Errorf("go-jose/go-jose: invalid JWK Set: key %d: %w", i, err)
		}

		// An empty kty is left to unmarshalJSON, which reports it as missing.
		if head.Kty != "" && !knownKeyTypes[head.Kty] {
			continue
		}

		var key JSONWebKey
		if err := key.unmarshalJSON(member, false); err != nil {
			if errors.Is(err, ErrUnsupportedKeyType) {
				continue
			}
			return nil, fmt.Errorf("go-jose/go-jose: invalid JWK Set: key %d: %w", i, err)
		}
		set.Keys = append(set.Keys, key)
	}

	return set, nil
}
