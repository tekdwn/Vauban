package main

import (
	"bytes"
	"crypto/tls"
	"os"
	"path/filepath"
	"testing"

	"github.com/tekdwn/Vauban/pkg/crypto"
)

func TestPKICLISubcommands(t *testing.T) {
	dir := t.TempDir()
	var stdout, stderr bytes.Buffer

	// 1. Bootstrap CA + server cert + offline admin Ed25519 keypair.
	err := run([]string{
		"pki", "bootstrap",
		"-out-dir", dir,
		"-server-cn", "vauban-server.internal",
		"-server-dns", "localhost,vauban-server.internal",
		"-server-ips", "127.0.0.1",
	}, &stdout, &stderr)
	if err != nil {
		t.Fatalf("pki bootstrap failed: %v\nstderr=%s", err, stderr.String())
	}

	// 2. Issue starfort and sapper agent certificates using `vauban-server pki issue`.
	for _, agent := range []struct {
		roleFlag string
		cn       string
		wantRole crypto.CertRole
	}{
		{roleFlag: "starfort", cn: "starfort-cli-01", wantRole: crypto.RoleStarfort},
		{roleFlag: "role:sapper", cn: "sapper-cli-01", wantRole: crypto.RoleSapper},
	} {
		certPath := filepath.Join(dir, agent.cn+".crt")
		keyPath := filepath.Join(dir, agent.cn+".key")
		err := run([]string{
			"pki", "issue",
			"-ca-cert", filepath.Join(dir, "ca.crt"),
			"-ca-key", filepath.Join(dir, "ca.key"),
			"-role", agent.roleFlag,
			"-cn", agent.cn,
			"-cert", certPath,
			"-key", keyPath,
		}, &stdout, &stderr)
		if err != nil {
			t.Fatalf("pki issue (%s) failed: %v\nstderr=%s", agent.cn, err, stderr.String())
		}

		pool, err := loadCertPoolFromFile(filepath.Join(dir, "ca.crt"))
		if err != nil {
			t.Fatalf("loadCertPoolFromFile: %v", err)
		}
		clientCert, err := tls.LoadX509KeyPair(certPath, keyPath)
		if err != nil {
			t.Fatalf("LoadX509KeyPair(%s): %v", agent.cn, err)
		}
		if _, err := crypto.BuildClientTLSConfig(pool, clientCert, "vauban-server.internal"); err != nil {
			t.Fatalf("BuildClientTLSConfig(%s): %v", agent.cn, err)
		}
		role, err := crypto.ExtractCertRole(clientCert.Leaf)
		if err != nil || role != agent.wantRole {
			t.Fatalf("ExtractCertRole(%s) = %q, err=%v; want %q", agent.cn, role, err, agent.wantRole)
		}
	}

	// 3. Verify bootstrapped Ed25519 keys parse cleanly.
	pubBytes, err := os.ReadFile(filepath.Join(dir, "admin_ed25519.pub"))
	if err != nil {
		t.Fatalf("read admin_ed25519.pub: %v", err)
	}
	if _, err := crypto.ParseEd25519PublicKeyPEM(pubBytes); err != nil {
		t.Fatalf("ParseEd25519PublicKeyPEM: %v", err)
	}
	privBytes, err := os.ReadFile(filepath.Join(dir, "admin_ed25519.key"))
	if err != nil {
		t.Fatalf("read admin_ed25519.key: %v", err)
	}
	if _, err := crypto.ParseEd25519PrivateKeyPEM(privBytes); err != nil {
		t.Fatalf("ParseEd25519PrivateKeyPEM: %v", err)
	}
}
