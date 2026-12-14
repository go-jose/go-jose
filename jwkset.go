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
//
// The "alg" of a key is kept as is and not checked against a list: a key whose
// "alg" go-jose doesn't know is used if its key material can be decoded. Which
// algorithms a token may use is decided by the caller, for example with the
// signatureAlgorithms argument of [ParseSigned].
//
// Keys are never left out because of their position in the set. If every key
// is left out, the result is an empty set. A token signed with a key that was
// left out fails verification with [ErrJWKSKidNotFound].
//
// The whole set is an error if the input is not an object with a "keys" array,
// if a member of that array is not an object, or if a key that is not left out
// has private or symmetric key material: publishing that material is a
// security problem that should not go unnoticed.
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
		var fields map[string]jsontext.Value
		if err := json.Unmarshal(member, &fields); err != nil || fields == nil {
			return nil, fmt.Errorf("go-jose/go-jose: invalid JWK Set: key %d is not a JSON object", i)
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
