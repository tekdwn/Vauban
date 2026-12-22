package worker

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/tekdwn/Vauban/internal/correlator"
	"github.com/tekdwn/Vauban/internal/sapper/config"
	"github.com/tekdwn/Vauban/internal/sapper/guard"
	"github.com/tekdwn/Vauban/internal/server"
	"github.com/tekdwn/Vauban/internal/store"
	"github.com/tekdwn/Vauban/pkg/crypto"
	"github.com/tekdwn/Vauban/pkg/protocol"
)

type workerStubDNS struct {
	token string
}

func (d workerStubDNS) LookupTXT(_ context.Context, name string) ([]string, error) {
	if name == "_vauban-verify.example.com" {
		return []string{guard.ComputeDomainOwnershipToken(d.token, "example.com")}, nil
	}
	return nil, errors.New("NXDOMAIN")
}

func (d workerStubDNS) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	if host == "example.com" {
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	}
	return nil, errors.New("no such host")
}

func TestSapperWorkerMTLSLoopAndScopeEnforcement(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// 1. Target HTTPS service audited by sapper (missing CSP -> triggers POSTURE_DRIFT on server!).
	targetTLS := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Strict-Transport-Security", "max-age=31536000")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Server", "nginx/1.26.1")
		w.WriteHeader(http.StatusOK)
	}))
	defer targetTLS.Close()
	targetPort := uint16(targetTLS.Listener.Addr().(*net.TCPAddr).Port)

	// 2. Spin up vauban-server ControlPlane with in-memory SQLite and strict TLS 1.3 mTLS.
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer st.Close()

	ca, err := crypto.NewRootCA("Vauban Sapper Worker Test CA", 24*time.Hour)
	if err != nil {
		t.Fatalf("NewRootCA: %v", err)
	}
	srvIssued, err := ca.IssueCertificate(crypto.IssueCertOptions{
		CommonName:  "vauban-server.internal",
		Role:        crypto.RoleServer,
		DNSNames:    []string{"vauban-server.internal", "localhost"},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
	})
	if err != nil {
		t.Fatalf("issue server cert: %v", err)
	}
	srvTLSCert, _ := srvIssued.TLSCertificate()
	srvTLSConfig, err := crypto.BuildServerTLSConfig(ca.CertPool(), srvTLSCert)
	if err != nil {
		t.Fatalf("BuildServerTLSConfig: %v", err)
	}

	sapperIssued, err := ca.IssueCertificate(crypto.IssueCertOptions{
		CommonName: "sapper-vps-eu-01",
		Role:       crypto.RoleSapper,
	})
	if err != nil {
		t.Fatalf("issue sapper cert: %v", err)
	}

	cp, err := server.New(server.Config{
		Store:          st,
		Correlator:     correlator.New(st, nil),
		AgentTLSConfig: srvTLSConfig,
		AdminToken:     "sapper-worker-test-admin-token",
	})
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}

	agentRawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen agent: %v", err)
	}
	agentLn := tls.NewListener(agentRawLn, srvTLSConfig)
	adminLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen admin: %v", err)
	}
	go func() { _ = cp.ServeListeners(ctx, agentLn, adminLn) }()

	// 3. Enqueue one valid in-scope job ("example.com") and one out-of-scope job ("thirdparty.invalid").
	now := time.Now().UTC()
	if err := st.EnqueuePerimeterJob(ctx, protocol.PerimeterAuditJob{
		JobID:            "job-in-scope-01",
		TargetHost:       "example.com",
		Ports:            []uint16{targetPort},
		CheckTLS:         true,
		CheckHTTPHeaders: true,
		CreatedAt:        now,
	}, ""); err != nil {
		t.Fatalf("EnqueuePerimeterJob in-scope: %v", err)
	}
	if err := st.EnqueuePerimeterJob(ctx, protocol.PerimeterAuditJob{
		JobID:            "job-out-of-scope-02",
		TargetHost:       "thirdparty.invalid",
		Ports:            []uint16{targetPort},
		CheckTLS:         true,
		CheckHTTPHeaders: true,
		CreatedAt:        now.Add(time.Second),
	}, ""); err != nil {
		t.Fatalf("EnqueuePerimeterJob out-of-scope: %v", err)
	}

	// 4. Configure and run sapper Worker PollOnce.
	dir := t.TempDir()
	caPath := filepath.Join(dir, "ca.crt")
	certPath := filepath.Join(dir, "sapper.crt")
	keyPath := filepath.Join(dir, "sapper.key")
	cfgPath := filepath.Join(dir, "sapper.json")

	_ = os.WriteFile(caPath, ca.CertPEM(), 0o600)
	_ = os.WriteFile(certPath, sapperIssued.CertPEM, 0o600)
	_ = os.WriteFile(keyPath, sapperIssued.KeyPEM, 0o600)

	const txtToken = "vauban-owner-token-e2e"
	cfgObj := config.Config{
		ServerURL:         "https://" + agentLn.Addr().String(),
		ServerName:        "vauban-server.internal",
		CACertPath:        caPath,
		ClientCertPath:    certPath,
		ClientKeyPath:     keyPath,
		AllowedTargets:    []string{"example.com", "127.0.0.1/32"},
		OwnershipTXTToken: txtToken,
		MaxConcurrency:    2,
		RequestsPerSecond: 25.0,
	}
	cfgBytes, _ := json.Marshal(cfgObj)
	_ = os.WriteFile(cfgPath, cfgBytes, 0o600)

	loadedCfg, err := config.LoadFile(cfgPath)
	if err != nil {
		t.Fatalf("config.LoadFile: %v", err)
	}

	targetRoots := x509.NewCertPool()
	targetRoots.AddCert(targetTLS.Certificate())

	w, err := New(loadedCfg, Options{
		Resolver:   workerStubDNS{token: txtToken},
		TLSRootCAs: targetRoots,
	})
	if err != nil {
		t.Fatalf("worker.New: %v", err)
	}

	// PollOnce processes both jobs: submits report for job-in-scope-01 and returns ErrTargetOutOfScope for job-out-of-scope-02.
	pollErr := w.PollOnce(ctx)
	if !errors.Is(pollErr, guard.ErrTargetOutOfScope) {
		t.Fatalf("expected PollOnce to report guard.ErrTargetOutOfScope for unauthorized job, got %v", pollErr)
	}

	// 5. Verify vauban-server received the report ONLY for example.com and flagged missing CSP POSTURE_DRIFT
	//    plus UNEXPECTED_EXPOSURE (because no HostExposurePolicy marked targetPort as intended_public yet).
	reports, err := st.ListLatestPerimeterReports(ctx)
	if err != nil || len(reports) != 1 || reports[0].TargetHost != "example.com" {
		t.Fatalf("expected 1 stored report for example.com, got %+v (err=%v)", reports, err)
	}
	findings, err := st.ListFindings(ctx, string(protocol.FindingStatusOpen))
	if err != nil || len(findings) != 2 {
		t.Fatalf("expected 2 open findings (POSTURE_DRIFT + unmapped UNEXPECTED_EXPOSURE), got %+v (err=%v)", findings, err)
	}
}
