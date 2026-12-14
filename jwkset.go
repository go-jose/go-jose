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

// knownKeyTypes are the "kty" values go-jose may be able to decode. Whether a
// particular key of such a type is supported (size, Go version) is decided
// while decoding it.
var knownKeyTypes = map[string]bool{
	"EC":  true,
	"RSA": true,
	"oct": true,
	"OKP": true,
	"AKP": true,
}

// privateKeyMembers are the JWK members that carry private or symmetric key
// material (RFC 7518, Section 6, and RFC 9964).
var privateKeyMembers = []string{"d", "p", "q", "dp", "dq", "qi", "oth", "k", "priv"}

// ParseJSONWebKeySet parses a JWK Set (RFC 7517, Section 5) of public keys.
// It is safe to use with untrusted input, such as a document fetched from a
// jwks_uri. opts may be nil.
//
// RFC 7517, Section 5, says to ignore keys "that use "kty" (key type) values
// that are not understood by them, that are missing required members, or for
// which values are out of the supported ranges". ParseJSONWebKeySet leaves
// such keys out instead of failing the whole set:
//
//   - a key whose "kty" go-jose doesn't know, or that has no "kty", and an EC
//     or OKP key whose "crv" go-jose doesn't know. The rest of the key is not
//     looked at.
//   - a key that can't be decoded into one of the Go key types go-jose uses,
//     for example because it is missing a required member, its key material
//     is invalid, or it is not supported with this version of Go.
//   - a key with a duplicate member name, which RFC 7517, Section 4, allows
//     a parser to reject.
//
// The "alg" of a key is kept as is and not checked against a list: a key whose
// "alg" go-jose doesn't know is used if its key material can be decoded. Which
// algorithms a token may use is decided by the caller, for example with the
// signatureAlgorithms argument of [ParseSigned].
//
// If every key is left out, the result is an empty set. A token signed with a
// key that was left out fails verification with [ErrJWKSKidNotFound].
//
// The whole set is an error if the input is not an object with a "keys" array,
// if the set itself has a duplicate member name, if a member of that array is
// not an object, or if a key that is not left out has private or symmetric key
// material: publishing that material is a security problem that should not go
// unnoticed.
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
			// The key is an object, so this is a duplicate member name.
			continue
		}

		// Look at kty and crv before anything else. They decide which other
		// members a key has, and a key that we don't understand must not fail
		// because of how its members are shaped.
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

// jwkSetKeys returns the members of the "keys" array of a JWK Set. Duplicate
// member names are an error in the set itself but not inside the members:
// ParseJSONWebKeySet leaves out a key with a duplicate member name instead of
// failing the set. This reads the input once, in linear time.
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

	// keys is nil if the set has no "keys" member. Kind reports 'n' when the
	// value is JSON null, as in {"keys":null}.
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

// jwkUnderstood reports whether go-jose knows the "kty" of a JWK and, for EC
// and OKP keys, its "crv". Both are required members.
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

// jwkStringMember returns the value of a JWK member that must be a string. ok
// is false if the member is missing or is not a string.
func jwkStringMember(fields map[string]jsontext.Value, name string) (value string, ok bool) {
	raw, present := fields[name]
	if !present || json.Unmarshal(raw, &value) != nil {
		return "", false
	}
	return value, true
}
