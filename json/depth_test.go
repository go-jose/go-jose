// Copyright 2026 The go-jose Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package json

import (
	"strings"
	"testing"
)

// TestMaxNestingDepth verifies that deeply nested input is rejected with an
// error instead of exhausting the stack (GO-2026-6812 / CVE-2026-116586).
func TestMaxNestingDepth(t *testing.T) {
	// One level beyond the limit must fail.
	deep := strings.Repeat("[", maxNestingDepth+1) + strings.Repeat("]", maxNestingDepth+1)

	var out interface{}
	if err := Unmarshal([]byte(deep), &out); err == nil {
		t.Fatal("expected an error for input nested deeper than maxNestingDepth")
	} else if !strings.Contains(err.Error(), "exceeded max depth") {
		t.Fatalf("unexpected error: %v", err)
	}

	// Objects are limited the same way.
	deepObj := strings.Repeat(`{"a":`, maxNestingDepth+1) + "1" + strings.Repeat("}", maxNestingDepth+1)
	if err := Unmarshal([]byte(deepObj), &out); err == nil {
		t.Fatal("expected an error for objects nested deeper than maxNestingDepth")
	}
}

// TestNestingDepthAllowed guards against over-restricting: input just inside the
// limit must still parse.
func TestNestingDepthAllowed(t *testing.T) {
	depth := maxNestingDepth - 1
	ok := strings.Repeat("[", depth) + strings.Repeat("]", depth)

	var out interface{}
	if err := Unmarshal([]byte(ok), &out); err != nil {
		t.Fatalf("input at depth %d must be accepted, got %v", depth, err)
	}
}
