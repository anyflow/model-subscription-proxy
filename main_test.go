package main

import (
	"bytes"
	"io"
	"path/filepath"
	"strings"
	"testing"
)

func TestProviderSelection(t *testing.T) {
	state := filepath.Join(t.TempDir(), "openai.credentials.json")
	var first string
	for _, provider := range []string{"", "openai"} {
		t.Setenv("PROXY_PROVIDER", provider)
		t.Setenv("OPENAI_STATE_FILE", "")
		if err := run(t.Context(), nil, nil, io.Discard, io.Discard); err == nil || !strings.Contains(err.Error(), "OPENAI_STATE_FILE") {
			t.Fatalf("provider %q: expected a missing state file setting, got %v", provider, err)
		}
		t.Setenv("OPENAI_STATE_FILE", state)
		var out bytes.Buffer
		if err := run(t.Context(), []string{"host-id"}, nil, &out, io.Discard); err != nil {
			t.Fatal(err)
		}
		if out.Len() == 0 || (first != "" && out.String() != first) {
			t.Fatalf("unexpected host ID for provider %q", provider)
		}
		first = out.String()
	}

	t.Setenv("PROXY_PROVIDER", "unknown")
	for _, args := range [][]string{nil, {"host-id"}} {
		if err := run(t.Context(), args, nil, io.Discard, io.Discard); err == nil || !strings.Contains(err.Error(), "unsupported PROXY_PROVIDER") {
			t.Fatalf("args %v: expected provider error, got %v", args, err)
		}
	}
}
