package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/tekdwn/Vauban/pkg/crypto"
)

func TestServerCertManagerAutoRenewsExpiredAndPersists(t *testing.T) {
	rootCA, err := crypto.NewRootCA("Vauban Test Root CA", 365*24*time.Hour)
	if err != nil {
		t.Fatalf("NewRootCA: %v", err)
	}
	issuingCA, _, _, err := rootCA.IssueIntermediateCA("Vauban Test Issuing CA", 90*24*time.Hour)
	if err != nil {
		t.Fatalf("IssueIntermediateCA: %v", err)
	}

	srvIssued, err := issuingCA.IssueCertificate(crypto.IssueCertOptions{
		CommonName:  "vauban-server.test",
		Role:        crypto.RoleServer,
		DNSNames:    []string{"vauban-server.test", "localhost"},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		Validity:    24 * time.Hour,
	})
	if err != nil {
		t.Fatalf("IssueCertificate: %v", err)
	}

	dir := t.TempDir()
	certPath := filepath.Join(dir, "server.crt")
	keyPath := filepath.Join(dir, "server.key")
	if err := os.WriteFile(certPath, srvIssued.CertPEM, 0o644); err != nil {
		t.Fatalf("write cert: %v", err)
	}
	if err := os.WriteFile(keyPath, srvIssued.KeyPEM, 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}

	initial, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		t.Fatalf("LoadX509KeyPair: %v", err)
	}
	initialLeaf, err := x509.ParseCertificate(initial.Certificate[0])
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}

	// 1. Fresh cert should NOT renew.
	var logBuf bytes.Buffer
	now := initialLeaf.NotBefore.Add(1 * time.Hour)
	mgr, err := newServerCertManager(initial, certPath, keyPath, issuingCA, 24*time.Hour, func() time.Time { return now }, &logBuf)
	if err != nil {
		t.Fatalf("newServerCertManager: %v", err)
	}
	if renewed, err := mgr.MaybeRenew(); err != nil || renewed {
		t.Fatalf("expected fresh cert not to renew, got renewed=%v err=%v", renewed, err)
	}

	// 2. Expired cert MUST auto-renew, preserve CN/SANs/role, update GetCertificate, and persist to disk.
	now = initialLeaf.NotAfter.Add(2 * time.Hour)
	renewed, err := mgr.MaybeRenew()
	if err != nil || !renewed {
		t.Fatalf("expected expired cert to renew, got renewed=%v err=%v", renewed, err)
	}
	got, err := mgr.GetCertificate(nil)
	if err != nil {
		t.Fatalf("GetCertificate: %v", err)
	}
	if got.Leaf.SerialNumber.Cmp(initialLeaf.SerialNumber) == 0 {
		t.Fatalf("expected renewed cert serial to differ from expired cert")
	}
	if got.Leaf.Subject.CommonName != "vauban-server.test" {
		t.Fatalf("CN = %q, want vauban-server.test", got.Leaf.Subject.CommonName)
	}
	if len(got.Leaf.DNSNames) != 2 || len(got.Leaf.IPAddresses) != 1 || !got.Leaf.IPAddresses[0].Equal(net.ParseIP("127.0.0.1")) {
		t.Fatalf("SANs not preserved: dns=%v ips=%v", got.Leaf.DNSNames, got.Leaf.IPAddresses)
	}
	if _, err := crypto.AuthorizeCertRole(got.Leaf, crypto.RoleServer); err != nil {
		t.Fatalf("renewed cert failed role authorization: %v", err)
	}

	reloaded, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		t.Fatalf("reload persisted keypair: %v", err)
	}
	reloadedLeaf, err := x509.ParseCertificate(reloaded.Certificate[0])
	if err != nil {
		t.Fatalf("parse reloaded leaf: %v", err)
	}
	if reloadedLeaf.SerialNumber.Cmp(got.Leaf.SerialNumber) != 0 {
		t.Fatalf("persisted cert serial does not match active renewed cert")
	}
}
