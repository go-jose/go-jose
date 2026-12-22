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

// JSONWebKeySetOptions changes how [ParseJSONWebKeySet] behaves.
// Options are no-op yet, present for future extensions without
// breaking compatibility.
type JSONWebKeySetOptions struct{}

// NewJSONWebKeySet returns a JWK Set containing a copy of the given keys.
func NewJSONWebKeySet(keys ...JSONWebKey) *JSONWebKeySet {
	return &JSONWebKeySet{keys: append([]JSONWebKey{}, keys...)}
}

// ParseJSONWebKeySet parses a JWK Set (RFC 7517, Section 5) of public keys.
// It is safe to use with untrusted input, such as a document fetched from a
// jwks_uri. opts may be nil.
//
// As RFC 7517 recommends, keys that can't be used are skipped instead of
// failing the whole set: an unknown "kty" or "crv", missing or invalid members,
// or a key that is not an object. A key's "alg" is not checked; callers choose
// algorithms with [ParseSigned]. If every key is skipped, the set is empty.
//
// It returns an error if the input is not an object with a "keys" array, if any
// object in it has duplicate member names, if two keys have the same non-empty
// "kid", or if a key with a supported "kty" and "crv" has private or symmetric
// key material. A key that is skipped does not count for "kid".
func ParseJSONWebKeySet(data []byte, opts *JSONWebKeySetOptions) (*JSONWebKeySet, error) {
	var raw struct {
		Keys []jsontext.Value `json:"keys"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("go-jose/go-jose: invalid JWK Set: %w", err)
	}
	// Keys is nil if "keys" is missing or null, but not if it is empty.
	if raw.Keys == nil {
		return nil, errors.New("go-jose/go-jose: invalid JWK Set: missing \"keys\" member")
	}

	set := &JSONWebKeySet{keys: []JSONWebKey{}}
	seen := map[string]struct{}{}

	for i, member := range raw.Keys {
		var key JSONWebKey
		err := key.unmarshalJSON(member, false)
		if errors.Is(err, errPrivateKey) {
			return nil, fmt.Errorf("go-jose/go-jose: invalid JWK Set: key %d: %w", i, err)
		}
		if err != nil {
			continue
		}
		if key.KeyID != "" {
			if _, ok := seen[key.KeyID]; ok {
				return nil, fmt.Errorf("go-jose/go-jose: invalid JWK Set: key %d: duplicate \"kid\" %q", i, key.KeyID)
			}
			seen[key.KeyID] = struct{}{}
		}
		set.keys = append(set.keys, key)
	}

	return set, nil
}

// ErrJWKSJSONUnsupported is returned by the JSON methods of [JSONWebKeySet].
// A JWK Set can't be read or written through encoding/json directly, so a
// struct that embeds a JSONWebKeySet fails loudly instead of losing its other
// fields.
var ErrJWKSJSONUnsupported = errors.New("go-jose/go-jose: JSONWebKeySet does not support encoding/json; use ParseJSONWebKeySet and MarshalJSONWebKeySet")

// UnmarshalJSON always returns [ErrJWKSJSONUnsupported]. Use
// [ParseJSONWebKeySet] instead.
//
// The method exists so that decoding into a JSONWebKeySet, or into a type that
// embeds one, is an error. A method promoted from an embedded JSONWebKeySet
// takes over decoding of the outer type, so one that succeeded would silently
// ignore any other field that type declares. Embedding JSONWebKeySet is not
// supported.
func (s *JSONWebKeySet) UnmarshalJSON([]byte) error {
	return ErrJWKSJSONUnsupported
}

// MarshalJSON always returns [ErrJWKSJSONUnsupported]. Use
// [MarshalJSONWebKeySet] instead. See [JSONWebKeySet.UnmarshalJSON] for why.
//
// The receiver is a value so that the method also applies to a set embedded by
// value in a struct that is marshaled by value. As a consequence, marshaling a
// struct with a nil embedded *JSONWebKeySet panics.
func (s JSONWebKeySet) MarshalJSON() ([]byte, error) {
	return nil, ErrJWKSJSONUnsupported
}

// MarshalJSONWebKeySet encodes a JWK Set as {"keys":[...]}. A nil or empty set
// is encoded with an empty array.
//
// Like [ParseJSONWebKeySet], it only handles public keys. It returns an error,
// and writes nothing, if any key is private or symmetric.
func MarshalJSONWebKeySet(s *JSONWebKeySet) ([]byte, error) {
	doc := struct {
		Keys []JSONWebKey `json:"keys"`
	}{Keys: []JSONWebKey{}}
	if s != nil && len(s.keys) > 0 {
		for i := range s.keys {
			if !s.keys[i].IsPublic() {
				return nil, fmt.Errorf("go-jose/go-jose: invalid JWK Set: key %d is not a public key", i)
			}
		}
		doc.Keys = s.keys
	}
	return json.Marshal(doc)
}
