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
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
)

// JSONWebKeySetOptions changes how [ParseJSONWebKeySet] behaves. There are no
// options yet: the type exists so that they can be added later without
// breaking compatibility. Passing nil selects the defaults.
type JSONWebKeySetOptions struct{}

// NewJSONWebKeySet returns a JWK Set containing a copy of the given keys.
func NewJSONWebKeySet(keys ...JSONWebKey) *JSONWebKeySet {
	return &JSONWebKeySet{Keys: append([]JSONWebKey{}, keys...)}
}

// knownKeyTypes are the "kty" values go-jose may be able to decode.
var knownKeyTypes = map[string]bool{
	"EC":  true,
	"RSA": true,
	"oct": true,
	"OKP": true,
	"AKP": true,
}

// privateKeyMembers hold private or symmetric key material.
var privateKeyMembers = []string{"d", "p", "q", "dp", "dq", "qi", "oth", "k", "priv"}

// ParseJSONWebKeySet parses a JWK Set (RFC 7517, Section 5) of public keys.
// It is safe to use with untrusted input, such as a document fetched from a
// jwks_uri. opts may be nil.
//
// As RFC 7517 recommends, keys that can't be used are skipped instead of
// failing the whole set: an unknown "kty" or "crv", missing or invalid
// members, or duplicate member names. A key's "alg" is not checked; callers
// choose algorithms with [ParseSigned]. If every key is skipped, the set is
// empty.
//
// It returns an error if the input is not an object with a "keys" array, if a
// member of "keys" is not an object, or if a key it keeps has private or
// symmetric key material.
func ParseJSONWebKeySet(data []byte, opts *JSONWebKeySetOptions) (*JSONWebKeySet, error) {
	keys, err := jwkSetKeys(data)
	if err != nil {
		return nil, fmt.Errorf("go-jose/go-jose: invalid JWK Set: %w", err)
	}

	set := &JSONWebKeySet{Keys: []JSONWebKey{}}

	for i, member := range keys {
		if member.Kind() != '{' {
			return nil, fmt.Errorf("go-jose/go-jose: invalid JWK Set: key %d is not a JSON object", i)
		}
		var fields map[string]jsontext.Value
		if err := json.Unmarshal(member, &fields); err != nil {
			// Duplicate member name.
			continue
		}

		// Check kty and crv first, so an unknown key isn't rejected for its
		// other members.
		if !jwkUnderstood(fields) {
			continue
		}

		for _, name := range privateKeyMembers {
			if _, ok := fields[name]; ok {
				return nil, fmt.Errorf("go-jose/go-jose: invalid JWK Set: key %d contains private or symmetric key material", i)
			}
		}

		var key JSONWebKey
		if err := key.unmarshalJSON(member, false); err != nil {
			continue
		}
		set.Keys = append(set.Keys, key)
	}

	return set, nil
}

// jwkSetKeys returns the "keys" array of a JWK Set. Duplicate member names are
// an error in the set itself, but allowed inside keys so they can be skipped.
func jwkSetKeys(data []byte) ([]jsontext.Value, error) {
	dec := jsontext.NewDecoder(bytes.NewReader(data), jsontext.AllowDuplicateNames(true))
	tok, err := dec.ReadToken()
	if err != nil {
		return nil, err
	}
	if tok.Kind() != '{' {
		return nil, errors.New("not a JSON object")
	}

	var keys jsontext.Value
	seen := map[string]bool{}
	for dec.PeekKind() != '}' {
		tok, err := dec.ReadToken()
		if err != nil {
			return nil, err
		}
		name := tok.String()
		if seen[name] {
			return nil, fmt.Errorf("duplicate member name %q", name)
		}
		seen[name] = true

		value, err := dec.ReadValue()
		if err != nil {
			return nil, err
		}
		if name == "keys" {
			keys = value.Clone()
		}
	}
	if _, err := dec.ReadToken(); err != nil {
		return nil, err
	}
	if _, err := dec.ReadToken(); err != io.EOF {
		return nil, errors.New("unexpected data after the JWK Set")
	}

	// 'n' is JSON null.
	if keys == nil || keys.Kind() == 'n' {
		return nil, errors.New("missing \"keys\" member")
	}
	if keys.Kind() != '[' {
		return nil, errors.New("\"keys\" member is not an array")
	}
	var members []jsontext.Value
	if err := json.Unmarshal(keys, &members, jsontext.AllowDuplicateNames(true)); err != nil {
		return nil, err
	}
	return members, nil
}

// jwkUnderstood reports whether go-jose knows the key's "kty" and "crv".
func jwkUnderstood(fields map[string]jsontext.Value) bool {
	kty, ok := jwkStringMember(fields, "kty")
	if !ok || !knownKeyTypes[kty] {
		return false
	}

	switch kty {
	case "EC":
		crv, ok := jwkStringMember(fields, "crv")
		return ok && ecCurves[crv] != nil
	case "OKP":
		crv, ok := jwkStringMember(fields, "crv")
		return ok && okpCurves[crv]
	}
	return true
}

// jwkStringMember returns a string member, or false if it is missing or not a
// string.
func jwkStringMember(fields map[string]jsontext.Value, name string) (value string, ok bool) {
	raw, present := fields[name]
	if !present || json.Unmarshal(raw, &value) != nil {
		return "", false
	}
	return value, true
}
