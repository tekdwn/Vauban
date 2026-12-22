package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestSapperCLIHelp(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if err := run([]string{"--help"}, &stdout, &stderr); err != nil {
		t.Fatalf("run(--help) unexpected error: %v", err)
	}
	if !strings.Contains(stderr.String(), "config") {
		t.Fatalf("expected -config flag in CLI help output, got:\n%s", stderr.String())
	}
}
