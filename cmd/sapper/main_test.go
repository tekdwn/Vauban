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

	"github.com/tekdwn/Vauban/internal/sapper/config"
	"github.com/tekdwn/Vauban/pkg/crypto"
	"github.com/tekdwn/Vauban/pkg/protocol"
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

func TestSapperEnrollSubcommandAndFingerprintPin(t *testing.T) {
	rootCA, err := crypto.NewRootCA("Vauban Sapper Enroll Test Root CA", 365*24*time.Hour)
	if err != nil {
		t.Fatalf("NewRootCA: %v", err)
	}
	issuingCA, _, _, err := rootCA.IssueIntermediateCA("Vauban Sapper Issuing CA", 30*24*time.Hour)
	if err != nil {
		t.Fatalf("IssueIntermediateCA: %v", err)
	}
	rootSum := sha256.Sum256(rootCA.Certificate().Raw)
	rootFPHex := hex.EncodeToString(rootSum[:])

	const bootstrapToken = "tok-sapper-0123456789abcdef"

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
			http.Error(w, "private key leaked in CSR", http.StatusBadRequest)
			return
		}
		if req.Token != bootstrapToken {
			http.Error(w, "invalid token", http.StatusUnauthorized)
			return
		}
		chainPEM, leaf, err := issuingCA.RenewClientCSR([]byte(req.CSRPEM), req.AgentID, crypto.RoleSapper, 24*time.Hour)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(protocol.EnrollCSRResponse{
			AgentID:             req.AgentID,
			Role:                string(crypto.RoleSapper),
			CertificatePEM:      string(chainPEM),
			CACertPEM:           string(rootCA.CertPEM()),
			CAFingerprintSHA256: rootFPHex,
			ServerURL:           "https://vauban.edge.example:8443",
			ExpiresAt:           leaf.NotAfter,
		})
	}))
	defer srv.Close()

	// 1. Mismatched -ca-fingerprint rejection.
	badDir := t.TempDir()
	var stdout, stderr bytes.Buffer
	if err := run([]string{
		"enroll",
		"-enroll-url", srv.URL,
		"-token", bootstrapToken,
		"-agent-id", "sapper-eu-01",
		"-pki-dir", filepath.Join(badDir, "pki"),
		"-config-out", filepath.Join(badDir, "sapper.json"),
		"-ca-fingerprint", strings.Repeat("ff", 32),
		"-allowed-targets", "edge.vauban.example.com",
	}, &stdout, &stderr); err == nil || !strings.Contains(err.Error(), "fingerprint mismatch") {
		t.Fatalf("expected CA fingerprint mismatch error, got: %v", err)
	}

	// 2. Successful sapper enrollment with valid pin, allowlists, and permission verification.
	okDir := t.TempDir()
	pkiDir := filepath.Join(okDir, "etc-vauban")
	cfgPath := filepath.Join(pkiDir, "sapper.json")
	stdout.Reset()
	stderr.Reset()
	if err := run([]string{
		"enroll",
		"-enroll-url", srv.URL,
		"-token", bootstrapToken,
		"-agent-id", "sapper-eu-01",
		"-platform", "docker",
		"-pki-dir", pkiDir,
		"-config-out", cfgPath,
		"-ca-fingerprint", rootFPHex,
		"-allowed-targets", "edge.vauban.example.com,203.0.113.0/24",
		"-allow-raw-ip-without-txt",
	}, &stdout, &stderr); err != nil {
		t.Fatalf("sapper enroll failed: %v\nstderr=%s", err, stderr.String())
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
		assertMode(filepath.Join(pkiDir, "sapper-eu-01.crt"), 0o644)
		assertMode(filepath.Join(pkiDir, "sapper-eu-01.key"), 0o600)
		assertMode(cfgPath, 0o640)
	}

	loaded, err := config.LoadFile(cfgPath)
	if err != nil {
		t.Fatalf("sapper config.LoadFile(%s) failed: %v", cfgPath, err)
	}
	if loaded.ServerURL != "https://vauban.edge.example:8443" || !loaded.AllowRawIPWithoutTXT || len(loaded.AllowedTargets) != 2 {
		t.Fatalf("unexpected loaded sapper config: %+v", loaded)
	}
}
