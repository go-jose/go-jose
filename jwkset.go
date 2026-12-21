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
	"errors"
	"fmt"

	"github.com/go-jose/go-jose/v4/json"
)

// JSONWebKeySetOptions changes how [ParseJSONWebKeySet] behaves.
// Options are no-op yet, present for future extensions without
// breaking compatibility.
type JSONWebKeySetOptions struct{}

// NewJSONWebKeySet returns a JWK Set containing a copy of the given keys.
func NewJSONWebKeySet(keys ...JSONWebKey) *JSONWebKeySet {
	return &JSONWebKeySet{Keys: append([]JSONWebKey{}, keys...)}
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
// object in it has duplicate member names, or if a key with a supported "kty"
// and "crv" has private or symmetric key material.
func ParseJSONWebKeySet(data []byte, opts *JSONWebKeySetOptions) (*JSONWebKeySet, error) {
	var raw struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("go-jose/go-jose: invalid JWK Set: %w", err)
	}
	// Keys is nil if "keys" is missing or null, but not if it is empty.
	if raw.Keys == nil {
		return nil, errors.New("go-jose/go-jose: invalid JWK Set: missing \"keys\" member")
	}

	set := &JSONWebKeySet{Keys: []JSONWebKey{}}

	for i, member := range raw.Keys {
		// Unlike encoding/json/v2, this package's json doesn't look for
		// duplicate member names inside a RawMessage. The member is already
		// known to be valid JSON, so decoding it into a map fails only for a
		// duplicate name.
		if len(member) > 0 && member[0] == '{' {
			var names map[string]json.RawMessage
			if err := json.Unmarshal(member, &names); err != nil {
				return nil, fmt.Errorf("go-jose/go-jose: invalid JWK Set: key %d: %w", i, err)
			}
		}

		var key JSONWebKey
		err := key.unmarshalJSON(member, false)
		if errors.Is(err, errPrivateKey) {
			return nil, fmt.Errorf("go-jose/go-jose: invalid JWK Set: key %d: %w", i, err)
		}
		if err != nil {
			continue
		}
		set.Keys = append(set.Keys, key)
	}

	return set, nil
}
