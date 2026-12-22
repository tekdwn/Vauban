package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestCLIDefaultsReadOnlyEnabled(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if err := run([]string{"--help"}, &stdout, &stderr); err != nil {
		t.Fatalf("run(--help) unexpected error: %v", err)
	}
	helpOut := stderr.String()
	if !strings.Contains(helpOut, "read-only") || !strings.Contains(helpOut, "default true") {
		t.Fatalf("expected --read-only (default true) in CLI help, got:\n%s", helpOut)
	}
}
