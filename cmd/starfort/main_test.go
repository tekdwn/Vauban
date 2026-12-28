package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/tekdwn/Vauban/internal/starfort/config"
	"github.com/tekdwn/Vauban/pkg/crypto"
	"github.com/tekdwn/Vauban/pkg/protocol"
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

func TestStarfortEnrollSubcommandAndFingerprintPin(t *testing.T) {
	rootCA, err := crypto.NewRootCA("Vauban Enroll Test Root CA", 365*24*time.Hour)
	if err != nil {
		t.Fatalf("NewRootCA: %v", err)
	}
	issuingCA, _, _, err := rootCA.IssueIntermediateCA("Vauban Enroll Test Issuing CA", 30*24*time.Hour)
	if err != nil {
		t.Fatalf("IssueIntermediateCA: %v", err)
	}
	adminPub, _, err := crypto.GenerateEd25519KeyPair()
	if err != nil {
		t.Fatalf("GenerateEd25519KeyPair: %v", err)
	}
	adminPubPEM, err := crypto.EncodeEd25519PublicKeyPEM(adminPub)
	if err != nil {
		t.Fatalf("EncodeEd25519PublicKeyPEM: %v", err)
	}

	rootSum := sha256.Sum256(rootCA.Certificate().Raw)
	rootFPHex := hex.EncodeToString(rootSum[:])

	const bootstrapToken = "tok-starfort-0123456789abcdef"

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/api/v1/enroll/csr" {
			http.NotFound(w, r)
			return
		}
		var req protocol.EnrollCSRRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if err := req.Validate(); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if strings.Contains(req.CSRPEM, "PRIVATE KEY") {
			http.Error(w, "private key leaked in CSR payload", http.StatusBadRequest)
			return
		}
		if req.Token != bootstrapToken {
			http.Error(w, "invalid token", http.StatusUnauthorized)
			return
		}
		chainPEM, leaf, err := issuingCA.RenewClientCSR([]byte(req.CSRPEM), req.AgentID, crypto.RoleStarfort, 24*time.Hour)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(protocol.EnrollCSRResponse{
			AgentID:             req.AgentID,
			Role:                string(crypto.RoleStarfort),
			CertificatePEM:      string(chainPEM),
			CACertPEM:           string(rootCA.CertPEM()),
			CAFingerprintSHA256: rootFPHex,
			AdminEd25519PubPEM:  string(adminPubPEM),
			ServerURL:           "https://vauban.internal.example:8443",
			ExpiresAt:           leaf.NotAfter,
		})
	}))
	defer srv.Close()

	// 1. Mismatched -ca-fingerprint MUST abort before writing any PKI or config files.
	badDir := t.TempDir()
	badPKI := filepath.Join(badDir, "pki")
	badCfg := filepath.Join(badDir, "starfort.json")
	var stdout, stderr bytes.Buffer
	err = run([]string{
		"enroll",
		"-enroll-url", srv.URL,
		"-token", bootstrapToken,
		"-agent-id", "starfort-k8s-node-01",
		"-pki-dir", badPKI,
		"-config-out", badCfg,
		"-ca-fingerprint", strings.Repeat("00", 32),
	}, &stdout, &stderr)
	if err == nil || !strings.Contains(err.Error(), "fingerprint mismatch") {
		t.Fatalf("expected CA fingerprint mismatch error, got: %v", err)
	}
	if _, statErr := os.Stat(badCfg); !os.IsNotExist(statErr) {
		t.Fatalf("expected no config written on CA fingerprint mismatch")
	}
	if _, statErr := os.Stat(filepath.Join(badPKI, "starfort-k8s-node-01.key")); !os.IsNotExist(statErr) {
		t.Fatalf("expected no private key written on CA fingerprint mismatch")
	}

	// 2. Valid enrollment with colon-formatted uppercase CA fingerprint pin and K8s settings.
	var colonPin strings.Builder
	for i := 0; i < len(rootFPHex); i += 2 {
		if i > 0 {
			colonPin.WriteByte(':')
		}
		colonPin.WriteString(strings.ToUpper(rootFPHex[i : i+2]))
	}

	okDir := t.TempDir()
	pkiDir := filepath.Join(okDir, "etc-vauban")
	cfgPath := filepath.Join(pkiDir, "starfort.json")
	noncePath := filepath.Join(okDir, "nonces.json")

	stdout.Reset()
	stderr.Reset()
	if err := run([]string{
		"enroll",
		"-enroll-url", srv.URL,
		"-token", bootstrapToken,
		"-agent-id", "starfort-k8s-node-01",
		"-platform", "kubernetes",
		"-pki-dir", pkiDir,
		"-config-out", cfgPath,
		"-ca-fingerprint", " " + colonPin.String() + " ",
		"-allowed-services", "nginx.service,sshd.service",
		"-allowed-packages", "openssl",
		"-allowed-firewall-ports", "22,443",
		"-allowed-k8s-namespaces", "apps,ingress-nginx",
		"-kube-enabled",
		"-cluster-name", "prod-eu",
		"-nonce-state-path", noncePath,
	}, &stdout, &stderr); err != nil {
		t.Fatalf("starfort enroll failed: %v\nstderr=%s", err, stderr.String())
	}

	if runtime.GOOS != "windows" {
		assertMode := func(p string, want os.FileMode) {
			t.Helper()
			info, err := os.Stat(p)
			if err != nil {
				t.Fatalf("stat %s: %v", p, err)
			}
			if got := info.Mode().Perm(); got != want {
				t.Fatalf("%s mode = %04o, want %04o", p, got, want)
			}
		}
		assertMode(pkiDir, 0o750)
		assertMode(filepath.Join(pkiDir, "ca.crt"), 0o644)
		assertMode(filepath.Join(pkiDir, "starfort-k8s-node-01.crt"), 0o644)
		assertMode(filepath.Join(pkiDir, "starfort-k8s-node-01.key"), 0o600)
		assertMode(filepath.Join(pkiDir, "admin_ed25519.pub"), 0o644)
		assertMode(cfgPath, 0o640)
	}

	loaded, err := config.LoadFile(cfgPath)
	if err != nil {
		t.Fatalf("config.LoadFile(%s) failed: %v", cfgPath, err)
	}
	if loaded.ServerURL != "https://vauban.internal.example:8443" || !loaded.KubeEnabled || loaded.ClusterName != "prod-eu" {
		t.Fatalf("unexpected loaded starfort config: %+v", loaded)
	}
	if len(loaded.Allowlist.AllowedK8sNamespaces) != 2 || loaded.Allowlist.AllowedK8sNamespaces[0] != "apps" {
		t.Fatalf("unexpected AllowedK8sNamespaces: %+v", loaded.Allowlist.AllowedK8sNamespaces)
	}
}
