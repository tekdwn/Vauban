// Package auditor implements sapper's non-destructive, rate-limited perimeter
// checks: TCP port reachability, TLS handshake & X.509 chain inspection, and
// passive HTTP(S) security header and Server banner auditing.
package auditor

import (
	"bytes"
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

const (
	maxPassiveBodyBytes  = 4096
	maxSSHBannerBytes    = 256
	maxShortProbeTimeout = 3 * time.Second
)

// compiledSensitivePaths is the strictly fixed, non-extensible allowlist of paths
// probed passively when PerimeterAuditJob.CheckHTTPPaths is enabled.
var compiledSensitivePaths = []string{
	"/.git/HEAD",
	"/.env",
	"/metrics",
	"/swagger.json",
	"/actuator/health",
}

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
	sshMeta   *protocol.SSHBannerMetadata
}

// AuditJob validates job against the local Scope & Ownership Guard and executes
// rate-limited TCP, TLS, passive HTTP header/path, and passive SSH banner checks across job.Ports.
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
			outcomes[i] = a.auditSinglePort(
				ctx,
				authTarget,
				p,
				job.CheckTLS,
				job.CheckHTTPHeaders,
				job.CheckHTTPPaths,
				job.CheckSSH,
			)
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
		if out.sshMeta != nil {
			report.SSHFindings = append(report.SSHFindings, *out.sshMeta)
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
	checkHTTPPaths bool,
	checkSSH bool,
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
		if httpMeta, ok := a.inspectHTTPHeaders(ctx, target, port, triedTLS, spokeTLS, checkHTTPPaths); ok {
			res.httpMeta = httpMeta
		}
	}

	if checkSSH && (port == 22 || port == 2222 || (res.tlsMeta == nil && res.httpMeta == nil)) {
		if sshMeta, ok := a.inspectSSHBanner(ctx, target, port); ok {
			res.sshMeta = sshMeta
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
	checkPaths bool,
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
		if findings, ok := a.probeHTTPScheme(ctx, target, port, scheme, checkPaths); ok {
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
	checkPaths bool,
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
	findings := &protocol.HTTPSecurityHeaderFindings{
		Port:                    port,
		StatusCode:              resp.StatusCode,
		HSTS:                    checkHeader(resp.Header, "Strict-Transport-Security"),
		CSP:                     checkHeader(resp.Header, "Content-Security-Policy"),
		XFrameOptions:           checkHeader(resp.Header, "X-Frame-Options"),
		XContentTypeOptions:     checkHeader(resp.Header, "X-Content-Type-Options"),
		ReferrerPolicy:          checkHeader(resp.Header, "Referrer-Policy"),
		ServerBannerExposed:     serverHdr != "",
		ServerBanner:            serverHdr,
		CORSWildcardCredentials: hasCORSWildcardCredentials(resp.Header),
		InsecureCookies:         auditInsecureCookies(resp.Header, scheme == "https"),
	}

	if checkPaths {
		findings.ExposedPaths = a.probeSensitivePaths(ctx, client, target, scheme, hostAuthority)
	}
	return findings, true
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
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxPassiveBodyBytes))
	_ = resp.Body.Close()
	return resp, nil
}

func (a *Auditor) shortProbeTimeout() time.Duration {
	if a.probeTimeout > 0 && a.probeTimeout < maxShortProbeTimeout {
		return a.probeTimeout
	}
	return maxShortProbeTimeout
}

func (a *Auditor) probeSensitivePaths(
	ctx context.Context,
	client *http.Client,
	target *guard.AuthorizedTarget,
	scheme string,
	hostAuthority string,
) []protocol.ExposedPathFinding {
	reqTimeout := a.shortProbeTimeout()
	var exposed []protocol.ExposedPathFinding

	for _, relPath := range compiledSensitivePaths {
		if err := a.waitRateLimit(ctx, target.DialAddr.String()); err != nil {
			break
		}
		reqCtx, cancel := context.WithTimeout(ctx, reqTimeout)
		req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, scheme+"://"+hostAuthority+relPath, nil)
		if err != nil {
			cancel()
			continue
		}
		req.Header.Set("User-Agent", a.userAgent)
		req.Header.Set("Accept", "*/*")

		resp, err := client.Do(req)
		if err != nil {
			cancel()
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, maxPassiveBodyBytes))
		_ = resp.Body.Close()
		cancel()

		if resp.StatusCode != http.StatusOK {
			continue
		}
		if evidence, matched := matchSensitivePathSignature(relPath, body); matched {
			exposed = append(exposed, protocol.ExposedPathFinding{
				Path:       relPath,
				StatusCode: resp.StatusCode,
				Evidence:   evidence,
			})
		}
	}
	return exposed
}

func hasCORSWildcardCredentials(h http.Header) bool {
	hasWildcard := false
	for _, v := range h.Values("Access-Control-Allow-Origin") {
		if strings.TrimSpace(v) == "*" {
			hasWildcard = true
			break
		}
	}
	if !hasWildcard {
		return false
	}
	for _, v := range h.Values("Access-Control-Allow-Credentials") {
		if strings.EqualFold(strings.TrimSpace(v), "true") {
			return true
		}
	}
	return false
}

// auditInsecureCookies inspects Set-Cookie headers and returns sorted, deduplicated
// cookie NAMES ONLY (never cookie values) when missing Secure (on TLS/HTTPS), HttpOnly, or SameSite.
func auditInsecureCookies(h http.Header, isTLS bool) []string {
	rawCookies := h.Values("Set-Cookie")
	if len(rawCookies) == 0 {
		return nil
	}
	seen := make(map[string]struct{})
	for _, raw := range rawCookies {
		parts := strings.Split(raw, ";")
		nv := strings.TrimSpace(parts[0])
		eq := strings.IndexByte(nv, '=')
		if eq <= 0 {
			continue
		}
		name := sanitizeCookieName(strings.TrimSpace(nv[:eq]))
		if name == "" {
			continue
		}

		var hasSecure, hasHttpOnly, hasSameSite bool
		for _, attr := range parts[1:] {
			attr = strings.TrimSpace(attr)
			if attr == "" {
				continue
			}
			ak, av, hasEq := strings.Cut(attr, "=")
			ak = strings.TrimSpace(ak)
			av = strings.TrimSpace(av)
			switch {
			case !hasEq && strings.EqualFold(ak, "Secure"):
				hasSecure = true
			case !hasEq && strings.EqualFold(ak, "HttpOnly"):
				hasHttpOnly = true
			case strings.EqualFold(ak, "SameSite") && hasEq && av != "":
				hasSameSite = true
			}
		}

		if (isTLS && !hasSecure) || !hasHttpOnly || !hasSameSite {
			seen[name] = struct{}{}
		}
	}
	if len(seen) == 0 {
		return nil
	}
	out := make([]string, 0, len(seen))
	for name := range seen {
		out = append(out, name)
	}
	slices.Sort(out)
	return out
}

func sanitizeCookieName(s string) string {
	if s == "" {
		return ""
	}
	for i := 0; i < len(s); i++ {
		b := s[i]
		if b <= 0x20 || b >= 0x7f || b == ';' || b == '=' || b == ',' {
			return ""
		}
	}
	return s
}

func matchSensitivePathSignature(path string, body []byte) (string, bool) {
	if len(body) == 0 {
		return "", false
	}
	text := string(body)
	lower := strings.ToLower(text)
	if strings.Contains(lower, "<html") || strings.Contains(lower, "<!doctype") {
		return "", false
	}

	switch path {
	case "/.git/HEAD":
		if idx := strings.Index(text, "ref: refs/"); idx >= 0 {
			line := firstLineFrom(text[idx:])
			return sanitizeEvidenceSnippet(line, 120), true
		}
		for _, rawLine := range strings.Split(text, "\n") {
			trimmed := strings.TrimSpace(rawLine)
			if trimmed == "" {
				continue
			}
			if isFortyHex(trimmed) {
				return trimmed, true
			}
			break
		}
		return "", false

	case "/.env":
		trimmedBody := strings.TrimSpace(text)
		if strings.HasPrefix(trimmedBody, "<") || strings.HasPrefix(trimmedBody, "{") || strings.HasPrefix(trimmedBody, "[") {
			return "", false
		}
		var redacted []string
		seenKeys := make(map[string]struct{})
		for _, rawLine := range strings.Split(text, "\n") {
			line := strings.TrimSpace(rawLine)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			if after, ok := strings.CutPrefix(line, "export "); ok {
				line = strings.TrimSpace(after)
			}
			key, _, ok := strings.Cut(line, "=")
			if !ok || !isEnvAssignmentKey(key) {
				continue
			}
			if _, dup := seenKeys[key]; dup {
				continue
			}
			seenKeys[key] = struct{}{}
			redacted = append(redacted, key+"=[redacted]")
			if len(redacted) >= 4 {
				break
			}
		}
		if len(redacted) == 0 {
			return "", false
		}
		return strings.Join(redacted, ", "), true

	case "/metrics":
		for _, marker := range []string{"# HELP ", "# TYPE "} {
			if idx := strings.Index(text, marker); idx >= 0 {
				line := firstLineFrom(text[idx:])
				return sanitizeEvidenceSnippet(line, 120), true
			}
		}
		return "", false

	case "/swagger.json":
		trimmedBody := strings.TrimSpace(text)
		if !strings.HasPrefix(trimmedBody, "{") {
			return "", false
		}
		for _, marker := range []string{`"openapi"`, `"swagger"`} {
			if idx := strings.Index(text, marker); idx >= 0 {
				return extractJSONKeyEvidence(text[idx:]), true
			}
		}
		return "", false

	case "/actuator/health":
		trimmedBody := strings.TrimSpace(text)
		if !strings.HasPrefix(trimmedBody, "{") {
			return "", false
		}
		if idx := strings.Index(text, `"status"`); idx >= 0 {
			return extractJSONKeyEvidence(text[idx:]), true
		}
		return "", false

	default:
		return "", false
	}
}

func isFortyHex(s string) bool {
	if len(s) != 40 {
		return false
	}
	for i := 0; i < 40; i++ {
		b := s[i]
		isHex := (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')
		if !isHex {
			return false
		}
	}
	return true
}

func isEnvAssignmentKey(key string) bool {
	if len(key) == 0 || len(key) > 128 {
		return false
	}
	first := key[0]
	if !((first >= 'A' && first <= 'Z') || first == '_') {
		return false
	}
	hasUpper := false
	for i := 0; i < len(key); i++ {
		b := key[i]
		if b >= 'A' && b <= 'Z' {
			hasUpper = true
			continue
		}
		if (b >= '0' && b <= '9') || b == '_' {
			continue
		}
		return false
	}
	return hasUpper
}

func firstLineFrom(s string) string {
	if nl := strings.IndexByte(s, '\n'); nl >= 0 {
		s = s[:nl]
	}
	return strings.TrimRight(s, "\r")
}

func extractJSONKeyEvidence(s string) string {
	line := firstLineFrom(s)
	for i := 0; i < len(line); i++ {
		if line[i] == ',' || line[i] == '}' {
			line = line[:i]
			break
		}
	}
	return sanitizeEvidenceSnippet(line, 100)
}

func sanitizeEvidenceSnippet(s string, maxLen int) string {
	var b strings.Builder
	prevSpace := false
	for i := 0; i < len(s); i++ {
		ch := s[i]
		switch {
		case ch == ' ' || ch == '\t':
			if !prevSpace && b.Len() > 0 {
				b.WriteByte(' ')
				prevSpace = true
			}
		case ch > 0x20 && ch < 0x7f:
			b.WriteByte(ch)
			prevSpace = false
		}
		if b.Len() >= maxLen {
			break
		}
	}
	return strings.TrimSpace(b.String())
}

func (a *Auditor) inspectSSHBanner(
	ctx context.Context,
	target *guard.AuthorizedTarget,
	port uint16,
) (*protocol.SSHBannerMetadata, bool) {
	if err := a.waitRateLimit(ctx, target.DialAddr.String()); err != nil {
		return nil, false
	}

	timeout := a.shortProbeTimeout()
	addrPort := netip.AddrPortFrom(target.DialAddr, port).String()
	dialer := net.Dialer{Timeout: timeout}
	conn, err := dialer.DialContext(ctx, "tcp", addrPort)
	if err != nil {
		return nil, false
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(timeout))

	// Read at most 256 bytes / first line and close immediately without sending any data.
	var buf [maxSSHBannerBytes]byte
	var total int
	for total < len(buf) {
		n, rErr := conn.Read(buf[total:])
		if n > 0 {
			total += n
			if bytes.IndexByte(buf[:total], '\n') >= 0 {
				break
			}
		}
		if rErr != nil {
			break
		}
	}
	_ = conn.Close()

	if total == 0 {
		return nil, false
	}
	banner, protoVer, ok := parseSSHBannerLine(string(buf[:total]))
	if !ok {
		return nil, false
	}
	return &protocol.SSHBannerMetadata{
		Port:            port,
		Banner:          banner,
		ProtocolVersion: protoVer,
	}, true
}

func parseSSHBannerLine(raw string) (string, string, bool) {
	line := firstLineFrom(raw)
	banner := sanitizeEvidenceSnippet(line, 200)
	if !strings.HasPrefix(banner, "SSH-") {
		return "", "", false
	}
	var protoVer string
	rest := strings.TrimPrefix(banner, "SSH-")
	if dash := strings.IndexByte(rest, '-'); dash > 0 {
		candidate := strings.TrimSpace(rest[:dash])
		if isValidSSHProtoVersion(candidate) {
			protoVer = candidate
		}
	}
	return banner, protoVer, true
}

func isValidSSHProtoVersion(s string) bool {
	if len(s) == 0 || len(s) > 16 {
		return false
	}
	for i := 0; i < len(s); i++ {
		b := s[i]
		if !((b >= '0' && b <= '9') || b == '.') {
			return false
		}
	}
	return true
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
