package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/go-jose/go-jose/v5"
)

func TestExpandWritesFullOutputToFile(t *testing.T) {
	signer, err := jose.NewSigner(
		jose.SigningKey{Algorithm: jose.HS256, Key: []byte("0123456789abcdef0123456789abcdef")},
		nil,
	)
	if err != nil {
		t.Fatalf("new signer: %v", err)
	}
	jws, err := signer.Sign([]byte("hello"))
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	compact, err := jws.CompactSerialize()
	if err != nil {
		t.Fatalf("compact serialize: %v", err)
	}

	dir := t.TempDir()
	inPath := filepath.Join(dir, "in.jws")
	outPath := filepath.Join(dir, "out.json")
	if err := os.WriteFile(inPath, []byte(compact), 0o600); err != nil {
		t.Fatalf("write input: %v", err)
	}

	oldIn, oldOut := inFile, outFile
	t.Cleanup(func() {
		inFile, outFile = oldIn, oldOut
	})

	if err := expand([]string{"--format", "JWS", "--in", inPath, "--out", outPath}); err != nil {
		t.Fatalf("expand failed: %v", err)
	}

	got, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("read output: %v", err)
	}
	if !strings.Contains(string(got), `"payload"`) || !strings.HasSuffix(string(got), "\n") {
		t.Fatalf("expected full JSON JWS ending with newline, got %q", string(got))
	}
}
