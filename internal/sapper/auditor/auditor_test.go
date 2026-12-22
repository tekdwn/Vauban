package auditor

import (
	"context"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tekdwn/Vauban/internal/sapper/guard"
	"github.com/tekdwn/Vauban/pkg/protocol"
)

type mockDNS struct {
	txts map[string][]string
	ips  map[string][]netip.Addr
}

func (m *mockDNS) LookupTXT(_ context.Context, name string) ([]string, error) {
	if v, ok := m.txts[name]; ok {
		return v, nil
	}
	return nil, errors.New("NXDOMAIN")
}

func (m *mockDNS) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	if v, ok := m.ips[host]; ok {
		return v, nil
	}
	return nil, errors.New("no such host")
}

func portOfListener(t *testing.T, ln net.Listener) uint16 {
	t.Helper()
	tcpAddr, ok := ln.Addr().(*net.TCPAddr)
	if !ok {
		t.Fatalf("unexpected listener addr %T", ln.Addr())
	}
	return uint16(tcpAddr.Port)
}

func closedLocalPort(t *testing.T) uint16 {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("allocate ephemeral port: %v", err)
	}
	port := portOfListener(t, ln)
	_ = ln.Close()
	return port
}

func TestAuditorWithHTTPTestTLSServerHardenedEndpoint(t *testing.T) {
	const customUA = "Vauban-Sapper-Test/1.0 (+audit)"
	const txtToken = "vauban-domain-proof-777"

	var observedUA atomic.Value
	var observedMethod atomic.Value

	// httptest.NewTLSServer issues a certificate with SANs for "example.com" and "127.0.0.1".
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		observedUA.Store(r.Header.Get("User-Agent"))
		observedMethod.Store(r.Method)
		w.Header().Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains; preload")
		w.Header().Set("Content-Security-Policy", "default-src 'self'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.WriteHeader(http.StatusOK)
	}))
	defer tlsSrv.Close()

	openPort := portOfListener(t, tlsSrv.Listener)
	closedPort := closedLocalPort(t)

	dns := &mockDNS{
		txts: map[string][]string{
			"_vauban-verify.example.com": {guard.ComputeDomainOwnershipToken(txtToken, "example.com")},
		},
		ips: map[string][]netip.Addr{
			"example.com": {netip.MustParseAddr("127.0.0.1")},
		},
	}

	// Include 127.0.0.1/32 in AllowedTargets so DNS resolution to loopback is permitted for this test.
	scopeGuard, err := guard.New(guard.Options{
		AllowedTargets:    []string{"example.com", "127.0.0.1/32"},
		OwnershipTXTToken: txtToken,
		Resolver:          dns,
	})
	if err != nil {
		t.Fatalf("guard.New: %v", err)
	}

	roots := x509.NewCertPool()
	roots.AddCert(tlsSrv.Certificate())

	aud, err := New(Options{
		Guard:             scopeGuard,
		MaxConcurrency:    2,
		RequestsPerSecond: 50.0,
		ProbeTimeout:      3 * time.Second,
		UserAgent:         customUA,
		TLSRootCAs:        roots,
	})
	if err != nil {
		t.Fatalf("auditor.New: %v", err)
	}

	job := protocol.PerimeterAuditJob{
		JobID:            "job-audit-hardened-01",
		TargetHost:       "example.com",
		Ports:            []uint16{openPort, closedPort},
		CheckTLS:         true,
		CheckHTTPHeaders: true,
		CreatedAt:        time.Now().UTC(),
	}

	report, err := aud.AuditJob(context.Background(), "sapper-01", job)
	if err != nil {
		t.Fatalf("AuditJob failed: %v", err)
	}

	if !report.OwnershipVerified {
		t.Fatalf("expected OwnershipVerified=true for DNS TXT verified domain")
	}
	if gotUA, _ := observedUA.Load().(string); gotUA != customUA {
		t.Fatalf("observed User-Agent = %q, want %q", gotUA, customUA)
	}
	if gotMethod, _ := observedMethod.Load().(string); gotMethod != http.MethodHead {
		t.Fatalf("expected passive HEAD request first, got %q", gotMethod)
	}

	// Verify reachability outcomes for openPort vs closedPort.
	if len(report.PortResults) != 2 {
		t.Fatalf("expected 2 PortResults, got %+v", report.PortResults)
	}
	reachMap := make(map[uint16]bool)
	for _, pr := range report.PortResults {
		reachMap[pr.Port] = pr.Reachable
	}
	if !reachMap[openPort] || reachMap[closedPort] {
		t.Fatalf("unexpected reachability map: %+v (open=%d closed=%d)", reachMap, openPort, closedPort)
	}

	// Verify TLS inspection metadata.
	if len(report.TLSFindings) != 1 {
		t.Fatalf("expected 1 TLSFinding, got %+v", report.TLSFindings)
	}
	tf := report.TLSFindings[0]
	if tf.Port != openPort || tf.ProtocolVersion != "TLS 1.3" || tf.CipherSuite == "" {
		t.Fatalf("unexpected TLS protocol/cipher metadata: %+v", tf)
	}
	if !tf.VerifiedChain || tf.Expired || tf.DaysUntilExpiry < 0 {
		t.Fatalf("expected VerifiedChain=true and non-expired cert, got %+v", tf)
	}
	if !slices.Contains(tf.SANs, "example.com") {
		t.Fatalf("expected SANs to contain example.com, got %v", tf.SANs)
	}

	// Verify HTTP security header inspection.
	if len(report.HTTPFindings) != 1 {
		t.Fatalf("expected 1 HTTPFinding, got %+v", report.HTTPFindings)
	}
	hf := report.HTTPFindings[0]
	if !hf.HSTS.Present || !hf.CSP.Present || !hf.XFrameOptions.Present || !hf.XContentTypeOptions.Present {
		t.Fatalf("expected all baseline security headers present, got %+v", hf)
	}
	if hf.ServerBannerExposed {
		t.Fatalf("expected ServerBannerExposed=false when Server header omitted, got %q", hf.ServerBanner)
	}
}

func TestAuditorDetectsDriftedHeadersBannerLeakageAndBlocksOutOfScopeTargets(t *testing.T) {
	var hitCount atomic.Int32

	// Drifted TLS server:
	// - Rejects HEAD with 405 (exercising passive GET / fallback)
	// - Emits 302 redirect to external host (must NOT be followed!)
	// - Exposes Server version banner ("Apache/2.4.58 (Ubuntu)")
	// - Lacks HSTS, CSP, X-Frame-Options, X-Content-Type-Options
	// - Untrusted self-signed cert (not added to auditor TLSRootCAs -> VerifiedChain=false)
	driftedSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hitCount.Add(1)
		w.Header().Set("Server", "Apache/2.4.58 (Ubuntu)")
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Location", "https://thirdparty-redirect.invalid/login")
		w.WriteHeader(http.StatusFound)
	}))
	defer driftedSrv.Close()

	srvPort := portOfListener(t, driftedSrv.Listener)

	scopeGuard, err := guard.New(guard.Options{
		AllowedTargets:       []string{"127.0.0.1/32"},
		OwnershipTXTToken:    "vauban-lab-token",
		AllowRawIPWithoutTXT: true,
	})
	if err != nil {
		t.Fatalf("guard.New: %v", err)
	}

	emptyRoots := x509.NewCertPool()
	aud, err := New(Options{
		Guard:             scopeGuard,
		MaxConcurrency:    2,
		RequestsPerSecond: 50.0,
		ProbeTimeout:      3 * time.Second,
		TLSRootCAs:        emptyRoots,
	})
	if err != nil {
		t.Fatalf("auditor.New: %v", err)
	}

	// 1. Out-of-scope target from compromised server must be rejected BEFORE opening any socket.
	outOfScopeJob := protocol.PerimeterAuditJob{
		JobID:            "job-malicious-thirdparty",
		TargetHost:       "unapproved-victim.example.org",
		Ports:            []uint16{srvPort},
		CheckTLS:         true,
		CheckHTTPHeaders: true,
		CreatedAt:        time.Now().UTC(),
	}
	if _, err := aud.AuditJob(context.Background(), "sapper-01", outOfScopeJob); !errors.Is(err, guard.ErrTargetOutOfScope) {
		t.Fatalf("expected ErrTargetOutOfScope, got %v", err)
	}
	if hitCount.Load() != 0 {
		t.Fatalf("expected 0 requests sent for out-of-scope job, got %d", hitCount.Load())
	}

	// 2. Authorized raw IP lab target detects unverified chain, missing headers, Server banner leak, and unfollowed 302.
	inScopeJob := protocol.PerimeterAuditJob{
		JobID:            "job-drifted-01",
		TargetHost:       "127.0.0.1",
		Ports:            []uint16{srvPort},
		CheckTLS:         true,
		CheckHTTPHeaders: true,
		CreatedAt:        time.Now().UTC(),
	}
	report, err := aud.AuditJob(context.Background(), "sapper-01", inScopeJob)
	if err != nil {
		t.Fatalf("AuditJob(inScopeJob) failed: %v", err)
	}
	if report.OwnershipVerified {
		t.Fatalf("expected OwnershipVerified=false on raw IP override target")
	}
	if len(report.TLSFindings) != 1 || report.TLSFindings[0].VerifiedChain {
		t.Fatalf("expected VerifiedChain=false against untrusted root pool, got %+v", report.TLSFindings)
	}
	if len(report.HTTPFindings) != 1 {
		t.Fatalf("expected 1 HTTPFinding, got %+v", report.HTTPFindings)
	}
	hf := report.HTTPFindings[0]
	if hf.StatusCode != http.StatusFound {
		t.Fatalf("expected redirect not followed (HTTP 302), got %d", hf.StatusCode)
	}
	if hf.HSTS.Present || hf.CSP.Present || hf.XFrameOptions.Present || hf.XContentTypeOptions.Present {
		t.Fatalf("expected missing security headers, got %+v", hf)
	}
	if !hf.ServerBannerExposed || hf.ServerBanner != "Apache/2.4.58 (Ubuntu)" {
		t.Fatalf("expected ServerBannerExposed with Apache version banner, got %+v", hf)
	}
}
