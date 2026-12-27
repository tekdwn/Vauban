package auditor

import (
	"context"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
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

func TestAuditorPassiveCORSInsecureCookiesAndSensitivePathRedaction(t *testing.T) {
	const superSecret = "s3cr3t_prod_db_pw_NEVER_LEAK"
	const cookieSecretVal = "cookie_tok_99887766_NEVER_LEAK"

	var externalRedirectHit atomic.Int32
	var pathHits atomic.Int32

	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("Access-Control-Allow-Origin", "*")
			w.Header().Set("Access-Control-Allow-Credentials", "True")
			// Hardened cookie -> should NOT be flagged.
			w.Header().Add("Set-Cookie", "__Host-ok=goodval; Path=/; Secure; HttpOnly; SameSite=Strict")
			// Missing Secure on HTTPS -> flagged by name only.
			w.Header().Add("Set-Cookie", "session_id="+cookieSecretVal+"; Path=/; HttpOnly; SameSite=Lax")
			// Missing HttpOnly -> flagged (and duplicated to verify deduplication).
			w.Header().Add("Set-Cookie", "ui_token="+cookieSecretVal+"; Path=/; Secure; SameSite=Strict")
			w.Header().Add("Set-Cookie", "ui_token=second; Path=/; Secure; SameSite=Strict")
			// Missing SameSite -> flagged.
			w.Header().Add("Set-Cookie", "legacy_auth="+cookieSecretVal+"; Path=/; Secure; HttpOnly")
			w.WriteHeader(http.StatusOK)
		case "/.git/HEAD":
			pathHits.Add(1)
			_, _ = io.WriteString(w, "ref: refs/heads/main\n")
		case "/.env":
			pathHits.Add(1)
			_, _ = io.WriteString(w, "# production config\nDB_PASSWORD="+superSecret+"\nexport API_TOKEN="+superSecret+"\n")
		case "/metrics":
			pathHits.Add(1)
			_, _ = io.WriteString(w, "# HELP http_requests_total Total requests.\n# TYPE http_requests_total counter\nhttp_requests_total 42\n")
		case "/swagger.json":
			pathHits.Add(1)
			_, _ = io.WriteString(w, `{"openapi":"3.1.0","info":{"title":"Demo"}}`)
		case "/actuator/health":
			pathHits.Add(1)
			// Redirect must NOT be followed and must NOT count as HTTP 200 exposed path.
			w.Header().Set("Location", "/redirect-target")
			w.WriteHeader(http.StatusFound)
		case "/redirect-target":
			externalRedirectHit.Add(1)
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer tlsSrv.Close()

	srvPort := portOfListener(t, tlsSrv.Listener)
	scopeGuard, err := guard.New(guard.Options{
		AllowedTargets:       []string{"127.0.0.1/32"},
		OwnershipTXTToken:    "vauban-lab-token",
		AllowRawIPWithoutTXT: true,
	})
	if err != nil {
		t.Fatalf("guard.New: %v", err)
	}
	aud, err := New(Options{
		Guard:             scopeGuard,
		MaxConcurrency:    2,
		RequestsPerSecond: 100.0,
		ProbeTimeout:      2 * time.Second,
	})
	if err != nil {
		t.Fatalf("auditor.New: %v", err)
	}

	// 1. CheckHTTPPaths=false must NOT probe sensitive paths, while still auditing CORS & cookies.
	noPathsJob := protocol.PerimeterAuditJob{
		JobID:            "job-cors-cookies-only",
		TargetHost:       "127.0.0.1",
		Ports:            []uint16{srvPort},
		CheckTLS:         true,
		CheckHTTPHeaders: true,
		CheckHTTPPaths:   false,
		CreatedAt:        time.Now().UTC(),
	}
	repNoPaths, err := aud.AuditJob(context.Background(), "sapper-01", noPathsJob)
	if err != nil {
		t.Fatalf("AuditJob(noPathsJob): %v", err)
	}
	if pathHits.Load() != 0 {
		t.Fatalf("expected 0 sensitive path probes when CheckHTTPPaths=false, got %d", pathHits.Load())
	}
	if len(repNoPaths.HTTPFindings) != 1 {
		t.Fatalf("expected 1 HTTPFinding, got %+v", repNoPaths.HTTPFindings)
	}
	hf0 := repNoPaths.HTTPFindings[0]
	if !hf0.CORSWildcardCredentials {
		t.Fatalf("expected CORSWildcardCredentials=true")
	}
	wantCookies := []string{"legacy_auth", "session_id", "ui_token"}
	if !slices.Equal(hf0.InsecureCookies, wantCookies) {
		t.Fatalf("InsecureCookies = %v, want %v", hf0.InsecureCookies, wantCookies)
	}
	for _, c := range hf0.InsecureCookies {
		if strings.Contains(c, cookieSecretVal) || strings.Contains(c, "=") {
			t.Fatalf("cookie value leaked in InsecureCookies: %q", c)
		}
	}

	// 2. CheckHTTPPaths=true probes compiled allowlist, verifies signatures, and redacts .env values.
	withPathsJob := noPathsJob
	withPathsJob.JobID = "job-with-paths-01"
	withPathsJob.CheckHTTPPaths = true
	repPaths, err := aud.AuditJob(context.Background(), "sapper-01", withPathsJob)
	if err != nil {
		t.Fatalf("AuditJob(withPathsJob): %v", err)
	}
	if externalRedirectHit.Load() != 0 {
		t.Fatalf("expected redirects on path probes never to be followed, got %d hits", externalRedirectHit.Load())
	}
	hf := repPaths.HTTPFindings[0]
	if len(hf.ExposedPaths) != 4 {
		t.Fatalf("expected 4 verified exposed paths (/.git/HEAD, /.env, /metrics, /swagger.json), got %+v", hf.ExposedPaths)
	}
	byPath := make(map[string]protocol.ExposedPathFinding, len(hf.ExposedPaths))
	for _, ep := range hf.ExposedPaths {
		if strings.Contains(ep.Evidence, superSecret) {
			t.Fatalf("CRITICAL: raw secret leaked in %s evidence: %q", ep.Path, ep.Evidence)
		}
		byPath[ep.Path] = ep
	}
	if gitEP, ok := byPath["/.git/HEAD"]; !ok || gitEP.Evidence != "ref: refs/heads/main" {
		t.Fatalf("unexpected /.git/HEAD finding: %+v", gitEP)
	}
	if envEP, ok := byPath["/.env"]; !ok || !strings.Contains(envEP.Evidence, "DB_PASSWORD=[redacted]") || !strings.Contains(envEP.Evidence, "API_TOKEN=[redacted]") {
		t.Fatalf("unexpected /.env finding: %+v", envEP)
	}
	if metEP, ok := byPath["/metrics"]; !ok || !strings.HasPrefix(metEP.Evidence, "# HELP http_requests_total") {
		t.Fatalf("unexpected /metrics finding: %+v", metEP)
	}
	if swEP, ok := byPath["/swagger.json"]; !ok || !strings.Contains(swEP.Evidence, `"openapi"`) {
		t.Fatalf("unexpected /swagger.json finding: %+v", swEP)
	}
}

func TestAuditorSPACatchAllDoesNotProduceExposedPathFalsePositives(t *testing.T) {
	// SPA catch-all returning HTTP 200 HTML (even containing words like "status", "openapi", "KEY=VAL")
	// must NOT produce false-positive ExposedPaths!
	spaSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Access-Control-Allow-Origin", "*") // Without Allow-Credentials: true -> false
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `<!DOCTYPE html>
<html><head><title>App</title></head>
<body>
SECRET_KEY=not_an_env_file
ref: refs/heads/fake
# HELP fake_metric
{"openapi":"3.0.0","status":"UP"}
</body></html>`)
	}))
	defer spaSrv.Close()

	spaPort := portOfListener(t, spaSrv.Listener)
	scopeGuard, err := guard.New(guard.Options{
		AllowedTargets:       []string{"127.0.0.1/32"},
		OwnershipTXTToken:    "vauban-lab-token",
		AllowRawIPWithoutTXT: true,
	})
	if err != nil {
		t.Fatalf("guard.New: %v", err)
	}
	aud, err := New(Options{
		Guard:             scopeGuard,
		MaxConcurrency:    2,
		RequestsPerSecond: 100.0,
		ProbeTimeout:      2 * time.Second,
	})
	if err != nil {
		t.Fatalf("auditor.New: %v", err)
	}

	job := protocol.PerimeterAuditJob{
		JobID:            "job-spa-catchall",
		TargetHost:       "127.0.0.1",
		Ports:            []uint16{spaPort},
		CheckTLS:         false,
		CheckHTTPHeaders: true,
		CheckHTTPPaths:   true,
		CreatedAt:        time.Now().UTC(),
	}
	report, err := aud.AuditJob(context.Background(), "sapper-01", job)
	if err != nil {
		t.Fatalf("AuditJob(spa): %v", err)
	}
	if len(report.HTTPFindings) != 1 {
		t.Fatalf("expected 1 HTTPFinding, got %+v", report.HTTPFindings)
	}
	if report.HTTPFindings[0].CORSWildcardCredentials {
		t.Fatalf("expected CORSWildcardCredentials=false without Allow-Credentials: true")
	}
	if len(report.HTTPFindings[0].ExposedPaths) != 0 {
		t.Fatalf("expected 0 ExposedPaths on SPA HTML catch-all, got %+v", report.HTTPFindings[0].ExposedPaths)
	}

	// Also verify detached 40-hex commit hash in /.git/HEAD and /actuator/health JSON match directly.
	if ev, ok := matchSensitivePathSignature("/.git/HEAD", []byte("0123456789abcdef0123456789abcdef01234567\n")); !ok || ev != "0123456789abcdef0123456789abcdef01234567" {
		t.Fatalf("expected 40-hex /.git/HEAD match, got ok=%v ev=%q", ok, ev)
	}
	if ev, ok := matchSensitivePathSignature("/actuator/health", []byte(`{"status":"UP","components":{}}`)); !ok || !strings.Contains(ev, `"status"`) {
		t.Fatalf("expected /actuator/health JSON match, got ok=%v ev=%q", ok, ev)
	}
}

func TestAuditorPassiveSSHBannerGrab(t *testing.T) {
	sshLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen fake ssh: %v", err)
	}
	defer sshLn.Close()

	var clientBytesReceived atomic.Int64
	go func() {
		for {
			conn, err := sshLn.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(500 * time.Millisecond))
				// Include an ANSI control byte (\x1b) to verify banner sanitization.
				_, _ = io.WriteString(c, "SSH-2.0-OpenSSH_9.7p1\x1b Debian-7\r\n")
				buf := make([]byte, 64)
				n, _ := c.Read(buf)
				if n > 0 {
					clientBytesReceived.Add(int64(n))
				}
			}(conn)
		}
	}()

	sshPort := portOfListener(t, sshLn)
	scopeGuard, err := guard.New(guard.Options{
		AllowedTargets:       []string{"127.0.0.1/32"},
		OwnershipTXTToken:    "vauban-lab-token",
		AllowRawIPWithoutTXT: true,
	})
	if err != nil {
		t.Fatalf("guard.New: %v", err)
	}
	aud, err := New(Options{
		Guard:             scopeGuard,
		MaxConcurrency:    2,
		RequestsPerSecond: 100.0,
		ProbeTimeout:      2 * time.Second,
	})
	if err != nil {
		t.Fatalf("auditor.New: %v", err)
	}

	// 1. CheckSSH=false does not populate SSHFindings.
	jobOff := protocol.PerimeterAuditJob{
		JobID:            "job-ssh-off",
		TargetHost:       "127.0.0.1",
		Ports:            []uint16{sshPort},
		CheckTLS:         false,
		CheckHTTPHeaders: false,
		CheckSSH:         false,
		CreatedAt:        time.Now().UTC(),
	}
	repOff, err := aud.AuditJob(context.Background(), "sapper-01", jobOff)
	if err != nil {
		t.Fatalf("AuditJob(jobOff): %v", err)
	}
	if len(repOff.SSHFindings) != 0 {
		t.Fatalf("expected 0 SSHFindings when CheckSSH=false, got %+v", repOff.SSHFindings)
	}

	// 2. CheckSSH=true grabs and sanitizes the SSH banner without sending any bytes on the SSH connection.
	jobOn := jobOff
	jobOn.JobID = "job-ssh-on"
	jobOn.CheckSSH = true
	repOn, err := aud.AuditJob(context.Background(), "sapper-01", jobOn)
	if err != nil {
		t.Fatalf("AuditJob(jobOn): %v", err)
	}
	if clientBytesReceived.Load() != 0 {
		t.Fatalf("expected passive SSH probe to send 0 bytes, server received %d bytes", clientBytesReceived.Load())
	}
	if len(repOn.SSHFindings) != 1 {
		t.Fatalf("expected 1 SSHFinding, got %+v", repOn.SSHFindings)
	}
	sf := repOn.SSHFindings[0]
	if sf.Port != sshPort || sf.ProtocolVersion != "2.0" {
		t.Fatalf("unexpected SSHFinding port/version: %+v", sf)
	}
	if sf.Banner != "SSH-2.0-OpenSSH_9.7p1 Debian-7" || strings.ContainsRune(sf.Banner, '\x1b') {
		t.Fatalf("expected sanitized SSH banner, got %q", sf.Banner)
	}
}
