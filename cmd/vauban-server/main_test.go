package main

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/tekdwn/Vauban/pkg/crypto"
)

func TestServeModeAndEd25519KeyFlags(t *testing.T) {
	dir := t.TempDir()
	var stdout, stderr bytes.Buffer

	// Bootstrap PKI in temp dir so certificate flags are valid when exercising runServe.
	if err := run([]string{
		"pki", "bootstrap",
		"-out-dir", dir,
		"-server-cn", "vauban-server.internal",
		"-server-dns", "localhost,vauban-server.internal",
		"-server-ips", "127.0.0.1",
	}, &stdout, &stderr); err != nil {
		t.Fatalf("pki bootstrap: %v", err)
	}

	pub1, priv1, err := crypto.GenerateEd25519KeyPair()
	if err != nil {
		t.Fatalf("GenerateEd25519KeyPair(1): %v", err)
	}
	pub2, _, err := crypto.GenerateEd25519KeyPair()
	if err != nil {
		t.Fatalf("GenerateEd25519KeyPair(2): %v", err)
	}

	privPEM, err := crypto.EncodeEd25519PrivateKeyPEM(priv1)
	if err != nil {
		t.Fatalf("EncodeEd25519PrivateKeyPEM: %v", err)
	}
	pub1PEM, _ := crypto.EncodeEd25519PublicKeyPEM(pub1)
	pub2PEM, _ := crypto.EncodeEd25519PublicKeyPEM(pub2)

	secureKeyPath := filepath.Join(dir, "admin_ed25519.key")
	if err := os.WriteFile(secureKeyPath, privPEM, 0o600); err != nil {
		t.Fatalf("WriteFile secureKeyPath: %v", err)
	}
	insecureKeyPath := filepath.Join(dir, "admin_ed25519_0644.key")
	if err := os.WriteFile(insecureKeyPath, privPEM, 0o644); err != nil {
		t.Fatalf("WriteFile insecureKeyPath: %v", err)
	}
	_ = os.Chmod(insecureKeyPath, 0o644)

	pub1Path := filepath.Join(dir, "admin1.pub")
	_ = os.WriteFile(pub1Path, pub1PEM, 0o644)
	pub2Path := filepath.Join(dir, "admin2.pub")
	_ = os.WriteFile(pub2Path, pub2PEM, 0o644)

	tokenPath := filepath.Join(dir, "admin.token")
	if err := os.WriteFile(tokenPath, []byte("cli-test-admin-bearer-token\n"), 0o600); err != nil {
		t.Fatalf("WriteFile tokenPath: %v", err)
	}

	baseArgs := func(extra ...string) []string {
		args := []string{
			"serve",
			"-db", ":memory:",
			"-admin-token-file", tokenPath,
			"-ca-cert", filepath.Join(dir, "ca.crt"),
			"-server-cert", filepath.Join(dir, "server.crt"),
			"-server-key", filepath.Join(dir, "server.key"),
		}
		return append(args, extra...)
	}

	// 1. Invalid -mode rejected.
	if err := run(baseArgs("-mode", "push"), &stdout, &stderr); err == nil || !strings.Contains(err.Error(), "invalid -mode") {
		t.Fatalf("expected invalid -mode error, got: %v", err)
	}

	// 2. Default (offline) and explicit -mode=offline reject -admin-ed25519-key.
	if err := run(baseArgs("-admin-ed25519-key", secureKeyPath), &stdout, &stderr); err == nil || !strings.Contains(err.Error(), "forbidden") {
		t.Fatalf("expected default offline mode to reject -admin-ed25519-key, got: %v", err)
	}
	if err := run(baseArgs("-mode", "offline", "-admin-ed25519-key", secureKeyPath), &stdout, &stderr); err == nil || !strings.Contains(err.Error(), "forbidden") {
		t.Fatalf("expected -mode=offline to reject -admin-ed25519-key, got: %v", err)
	}

	// 3. -mode=active requires -admin-ed25519-key.
	if err := run(baseArgs("-mode", "active"), &stdout, &stderr); err == nil || !strings.Contains(err.Error(), "required") {
		t.Fatalf("expected -mode=active without key to fail, got: %v", err)
	}

	// 4. -mode=active rejects 0644 private key permissions on Unix.
	if runtime.GOOS != "windows" {
		if err := run(baseArgs("-mode", "active", "-admin-ed25519-key", insecureKeyPath), &stdout, &stderr); err == nil || !strings.Contains(err.Error(), "insecure mode") {
			t.Fatalf("expected 0644 Ed25519 private key to be rejected, got: %v", err)
		}
	}

	// 5. -mode=active with secure 0600 key loads key cleanly, and rejects mismatched -admin-ed25519-pub in server.New.
	loadedPriv, err := loadAdminEd25519PrivateKeyFile(secureKeyPath)
	if err != nil || !bytes.Equal(loadedPriv, priv1) {
		t.Fatalf("loadAdminEd25519PrivateKeyFile(0600) failed: %v", err)
	}
	if err := run(baseArgs(
		"-mode", "active",
		"-admin-ed25519-key", secureKeyPath,
		"-admin-ed25519-pub", pub2Path,
	), &stdout, &stderr); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("expected mismatched pub/priv key error from server.New, got: %v", err)
	}

	// 6. Enrollment flags (-public-agent-url, -public-enroll-url, -agent-bin-dir, -k8s-image) parse and validate HTTPS requirement on -public-agent-url.
	if err := run(baseArgs(
		"-public-agent-url", "http://insecure.example.com:8443",
		"-public-enroll-url", "https://enroll.example.com:9444",
		"-agent-bin-dir", dir,
		"-k8s-image", "ghcr.io/tekdwn/vauban:latest",
	), &stdout, &stderr); err == nil || !strings.Contains(err.Error(), "PublicAgentURL") {
		t.Fatalf("expected non-HTTPS -public-agent-url to fail validation, got: %v", err)
	}
	_ = pub1Path
}
