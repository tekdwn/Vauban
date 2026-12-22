// Package auditor implements sapper's non-destructive, rate-limited perimeter
// checks: TCP port reachability, TLS handshake & X.509 chain inspection, and
// passive HTTP(S) security header and Server banner auditing.
package auditor

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/tekdwn/Vauban/internal/sapper/config"
	"github.com/tekdwn/Vauban/internal/sapper/guard"
	"github.com/tekdwn/Vauban/pkg/protocol"
)

// Options configures a non-destructive perimeter Auditor.
type Options struct {
	Guard             *guard.Guard
	MaxConcurrency    int
	RequestsPerSecond float64
	ProbeTimeout      time.Duration
	UserAgent         string
	TLSRootCAs        *x509.CertPool // Defaults to host system root CAs when nil
	NowFn             func() time.Time
}

// Auditor executes scoped, rate-limited, non-destructive perimeter audits.
type Auditor struct {
	guard          *guard.Guard
	maxConcurrency int
	probeTimeout   time.Duration
	userAgent      string
	tlsRootCAs     *x509.CertPool
	nowFn          func() time.Time
	limiter        *ratePacer
	perTargetRPS   float64
	targetMu       sync.Mutex
	targetLimiters map[string]*ratePacer
}

// New constructs an Auditor enforcing the supplied Guard and rate/concurrency ceilings.
func New(opts Options) (*Auditor, error) {
	if opts.Guard == nil {
		return nil, errors.New("sapper/auditor: Guard is required")
	}
	conc := opts.MaxConcurrency
	if conc <= 0 {
		conc = config.DefaultMaxConcurrency
	}
	if conc > config.MaxAllowedConcurrency {
		conc = config.MaxAllowedConcurrency
	}
	rps := opts.RequestsPerSecond
	if rps <= 0 {
		rps = config.DefaultRequestsPerSecond
	}
	if rps > config.MaxAllowedRequestsPerSec {
		rps = config.MaxAllowedRequestsPerSec
	}
	timeout := opts.ProbeTimeout
	if timeout <= 0 {
		timeout = config.DefaultProbeTimeout
	}
	ua := strings.TrimSpace(opts.UserAgent)
	if ua == "" {
		ua = config.DefaultUserAgent
	}
	nowFn := opts.NowFn
	if nowFn == nil {
		nowFn = time.Now
	}

	targetRPS := rps / 2.0
	if targetRPS < 1.0 {
		targetRPS = rps
	}

	return &Auditor{
		guard:          opts.Guard,
		maxConcurrency: conc,
		probeTimeout:   timeout,
		userAgent:      ua,
		tlsRootCAs:     opts.TLSRootCAs,
		nowFn:          nowFn,
		limiter:        newRatePacer(rps),
		perTargetRPS:   targetRPS,
		targetLimiters: make(map[string]*ratePacer),
	}, nil
}

func (a *Auditor) waitRateLimit(ctx context.Context, targetKey string) error {
	a.targetMu.Lock()
	tl, ok := a.targetLimiters[targetKey]
	if !ok {
		tl = newRatePacer(a.perTargetRPS)
		a.targetLimiters[targetKey] = tl
	}
	a.targetMu.Unlock()

	if err := tl.Wait(ctx); err != nil {
		return err
	}
	return a.limiter.Wait(ctx)
}

type perPortOutcome struct {
	portReach protocol.PortReachability
	tlsMeta   *protocol.TLSCertificateMetadata
	httpMeta  *protocol.HTTPSecurityHeaderFindings
}

// AuditJob validates job against the local Scope & Ownership Guard and executes
// rate-limited TCP, TLS, and passive HTTP header checks across job.Ports.
func (a *Auditor) AuditJob(ctx context.Context, agentID string, job protocol.PerimeterAuditJob) (protocol.PerimeterAuditReport, error) {
	if err := job.Validate(); err != nil {
		return protocol.PerimeterAuditReport{}, err
	}

	// Invariant 4: enforce local allowed_targets and _vauban-verify.<domain> DNS TXT
	// ownership proof BEFORE opening any network socket.
	authTarget, err := a.guard.Authorize(ctx, job.TargetHost)
	if err != nil {
		return protocol.PerimeterAuditReport{}, err
	}

	ports := slices.Clone(job.Ports)
	slices.Sort(ports)

	outcomes := make([]perPortOutcome, len(ports))
	sem := make(chan struct{}, a.maxConcurrency)
	var wg sync.WaitGroup

	for idx, port := range ports {
		wg.Add(1)
		go func(i int, p uint16) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				outcomes[i] = perPortOutcome{
					portReach: protocol.PortReachability{
						Port:      p,
						Reachable: false,
						Error:     ctx.Err().Error(),
					},
				}
				return
			}
			outcomes[i] = a.auditSinglePort(ctx, authTarget, p, job.CheckTLS, job.CheckHTTPHeaders)
		}(idx, port)
	}
	wg.Wait()

	if err := ctx.Err(); err != nil {
		return protocol.PerimeterAuditReport{}, err
	}

	report := protocol.PerimeterAuditReport{
		JobID:             job.JobID,
		AgentID:           agentID,
		TargetHost:        job.TargetHost,
		OwnershipVerified: authTarget.OwnershipVerified,
		AuditedAt:         a.nowFn().UTC(),
		PortResults:       make([]protocol.PortReachability, 0, len(outcomes)),
	}
	for _, out := range outcomes {
		report.PortResults = append(report.PortResults, out.portReach)
		if out.tlsMeta != nil {
			report.TLSFindings = append(report.TLSFindings, *out.tlsMeta)
		}
		if out.httpMeta != nil {
			report.HTTPFindings = append(report.HTTPFindings, *out.httpMeta)
		}
	}

	if err := report.Validate(); err != nil {
		return protocol.PerimeterAuditReport{}, err
	}
	return report, nil
}

func (a *Auditor) auditSinglePort(
	ctx context.Context,
	target *guard.AuthorizedTarget,
	port uint16,
	checkTLS bool,
	checkHTTP bool,
) perPortOutcome {
	reach := a.probeTCPReachability(ctx, target.DialAddr, port)
	res := perPortOutcome{portReach: reach}
	if !reach.Reachable {
		return res
	}

	var spokeTLS bool
	var triedTLS bool
	if checkTLS {
		triedTLS = true
		if tlsMeta, ok := a.inspectTLS(ctx, target, port); ok {
			spokeTLS = true
			res.tlsMeta = tlsMeta
		}
	}

	if checkHTTP {
		if httpMeta, ok := a.inspectHTTPHeaders(ctx, target, port, triedTLS, spokeTLS); ok {
			res.httpMeta = httpMeta
		}
	}
	return res
}

func (a *Auditor) probeTCPReachability(ctx context.Context, addr netip.Addr, port uint16) protocol.PortReachability {
	if err := a.waitRateLimit(ctx, addr.String()); err != nil {
		return protocol.PortReachability{Port: port, Reachable: false, Error: err.Error()}
	}

	addrPort := netip.AddrPortFrom(addr, port).String()
	dialer := net.Dialer{Timeout: a.probeTimeout}
	start := time.Now()
	conn, err := dialer.DialContext(ctx, "tcp", addrPort)
	elapsedMs := time.Since(start).Milliseconds()
	if err != nil {
		return protocol.PortReachability{
			Port:      port,
			Reachable: false,
			Error:     sanitizeNetErr(err),
		}
	}
	_ = conn.Close()

	if elapsedMs < 0 {
		elapsedMs = 0
	}
	return protocol.PortReachability{
		Port:      port,
		Reachable: true,
		LatencyMs: elapsedMs,
	}
}

func (a *Auditor) inspectTLS(ctx context.Context, target *guard.AuthorizedTarget, port uint16) (*protocol.TLSCertificateMetadata, bool) {
	if err := a.waitRateLimit(ctx, target.DialAddr.String()); err != nil {
		return nil, false
	}

	addrPort := netip.AddrPortFrom(target.DialAddr, port).String()
	dialer := net.Dialer{Timeout: a.probeTimeout}
	rawConn, err := dialer.DialContext(ctx, "tcp", addrPort)
	if err != nil {
		return nil, false
	}
	defer rawConn.Close()
	_ = rawConn.SetDeadline(time.Now().Add(a.probeTimeout))

	// Allow passive handshake completion even against expired/self-signed/legacy TLS targets
	// so sapper can extract leaf metadata and explicitly evaluate x509.Certificate.Verify below.
	tlsCfg := &tls.Config{
		ServerName:         sniServerName(target),
		MinVersion:         tls.VersionTLS10,
		InsecureSkipVerify: true, //nolint:gosec // Verified explicitly via leaf.Verify() below
	}
	tlsConn := tls.Client(rawConn, tlsCfg)
	defer tlsConn.Close()

	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return nil, false
	}

	state := tlsConn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		return nil, false
	}

	now := a.nowFn().UTC()
	leaf := state.PeerCertificates[0]
	intermediates := x509.NewCertPool()
	for _, ic := range state.PeerCertificates[1:] {
		intermediates.AddCert(ic)
	}

	verifyOpts := x509.VerifyOptions{
		DNSName:       target.TargetHost,
		Intermediates: intermediates,
		Roots:         a.tlsRootCAs,
		CurrentTime:   now,
	}
	_, verifyErr := leaf.Verify(verifyOpts)

	remainingHours := leaf.NotAfter.Sub(now).Hours()
	daysLeft := int(math.Floor(remainingHours / 24.0))

	return &protocol.TLSCertificateMetadata{
		Port:            port,
		ProtocolVersion: tlsVersionString(state.Version),
		CipherSuite:     tls.CipherSuiteName(state.CipherSuite),
		Subject:         leaf.Subject.String(),
		Issuer:          leaf.Issuer.String(),
		SANs:            extractSANs(leaf),
		NotBefore:       leaf.NotBefore.UTC(),
		ExpiresAt:       leaf.NotAfter.UTC(),
		DaysUntilExpiry: daysLeft,
		Expired:         !now.Before(leaf.NotAfter),
		VerifiedChain:   verifyErr == nil,
	}, true
}

func (a *Auditor) inspectHTTPHeaders(
	ctx context.Context,
	target *guard.AuthorizedTarget,
	port uint16,
	triedTLS bool,
	spokeTLS bool,
) (*protocol.HTTPSecurityHeaderFindings, bool) {
	var schemes []string
	switch {
	case triedTLS && spokeTLS:
		schemes = []string{"https"}
	case triedTLS && !spokeTLS:
		schemes = []string{"http"}
	default:
		schemes = []string{"https", "http"}
	}

	for _, scheme := range schemes {
		if findings, ok := a.probeHTTPScheme(ctx, target, port, scheme); ok {
			return findings, true
		}
	}
	return nil, false
}

func (a *Auditor) probeHTTPScheme(
	ctx context.Context,
	target *guard.AuthorizedTarget,
	port uint16,
	scheme string,
) (*protocol.HTTPSecurityHeaderFindings, bool) {
	if err := a.waitRateLimit(ctx, target.DialAddr.String()); err != nil {
		return nil, false
	}

	pinnedAddrPort := netip.AddrPortFrom(target.DialAddr, port).String()
	dialer := net.Dialer{Timeout: a.probeTimeout}

	tr := &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(dCtx context.Context, network, _ string) (net.Conn, error) {
			// Always connect strictly to the Guard-authorized pinned IP:port to defeat DNS rebinding.
			return dialer.DialContext(dCtx, "tcp", pinnedAddrPort)
		},
		TLSClientConfig: &tls.Config{
			ServerName:         sniServerName(target),
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: true, //nolint:gosec // Passive header check; TLS chain trust is reported separately in TLSFindings
		},
		TLSHandshakeTimeout:   a.probeTimeout,
		ResponseHeaderTimeout: a.probeTimeout,
	}
	defer tr.CloseIdleConnections()

	client := &http.Client{
		Transport: tr,
		Timeout:   a.probeTimeout,
		// Invariant 4: never follow redirects (which could escape target/scope boundaries).
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	hostAuthority := formatHostPort(target.TargetHost, port)
	reqURL := scheme + "://" + hostAuthority + "/"

	resp, err := a.sendPassiveRequest(ctx, client, http.MethodHead, reqURL)
	if err != nil {
		return nil, false
	}
	if resp.StatusCode == http.StatusMethodNotAllowed || resp.StatusCode == http.StatusNotImplemented {
		// Fall back once to a passive GET / if HEAD is unsupported.
		if err := a.waitRateLimit(ctx, target.DialAddr.String()); err == nil {
			if getResp, gErr := a.sendPassiveRequest(ctx, client, http.MethodGet, reqURL); gErr == nil {
				resp = getResp
			}
		}
	}

	serverHdr := strings.TrimSpace(resp.Header.Get("Server"))
	return &protocol.HTTPSecurityHeaderFindings{
		Port:                port,
		StatusCode:          resp.StatusCode,
		HSTS:                checkHeader(resp.Header, "Strict-Transport-Security"),
		CSP:                 checkHeader(resp.Header, "Content-Security-Policy"),
		XFrameOptions:       checkHeader(resp.Header, "X-Frame-Options"),
		XContentTypeOptions: checkHeader(resp.Header, "X-Content-Type-Options"),
		ReferrerPolicy:      checkHeader(resp.Header, "Referrer-Policy"),
		ServerBannerExposed: serverHdr != "",
		ServerBanner:        serverHdr,
	}, true
}

func (a *Auditor) sendPassiveRequest(ctx context.Context, client *http.Client, method, reqURL string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, reqURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", a.userAgent)
	req.Header.Set("Accept", "*/*")

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	// Drain at most 4 KiB and close immediately; sapper inspects headers only.
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
	return resp, nil
}

func checkHeader(h http.Header, name string) protocol.HeaderCheck {
	vals := h.Values(name)
	if len(vals) == 0 {
		return protocol.HeaderCheck{Present: false}
	}
	joined := strings.TrimSpace(strings.Join(vals, "; "))
	if joined == "" {
		return protocol.HeaderCheck{Present: false}
	}
	return protocol.HeaderCheck{
		Present: true,
		Value:   joined,
	}
}

func sniServerName(target *guard.AuthorizedTarget) string {
	if target != nil && target.IsDomain {
		return target.TargetHost
	}
	return ""
}

func formatHostPort(host string, port uint16) string {
	return net.JoinHostPort(host, strconv.FormatUint(uint64(port), 10))
}

func extractSANs(cert *x509.Certificate) []string {
	var sans []string
	sans = append(sans, cert.DNSNames...)
	for _, ip := range cert.IPAddresses {
		sans = append(sans, ip.String())
	}
	return sans
}

func tlsVersionString(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "TLS 1.3"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS10:
		return "TLS 1.0"
	default:
		return fmt.Sprintf("0x%04x", v)
	}
}

func sanitizeNetErr(err error) string {
	if err == nil {
		return ""
	}
	s := err.Error()
	if len(s) > 256 {
		return s[:256]
	}
	return s
}

// ratePacer enforces a strict upper bound on probe operations per second across goroutines.
type ratePacer struct {
	interval time.Duration
	mu       sync.Mutex
	nextSlot time.Time
}

func newRatePacer(rps float64) *ratePacer {
	interval := time.Duration(float64(time.Second) / rps)
	if interval <= 0 {
		interval = time.Millisecond
	}
	return &ratePacer{interval: interval}
}

func (p *ratePacer) Wait(ctx context.Context) error {
	p.mu.Lock()
	now := time.Now()
	wait := time.Duration(0)
	if p.nextSlot.After(now) {
		wait = p.nextSlot.Sub(now)
		p.nextSlot = p.nextSlot.Add(p.interval)
	} else {
		p.nextSlot = now.Add(p.interval)
	}
	p.mu.Unlock()

	if wait <= 0 {
		return ctx.Err()
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
