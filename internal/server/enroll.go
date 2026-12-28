package server

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tekdwn/Vauban/internal/store"
	"github.com/tekdwn/Vauban/pkg/crypto"
	"github.com/tekdwn/Vauban/pkg/protocol"
)

const (
	defaultEnrollTokenTTLSeconds = 3600
	defaultAgentBinDir           = "/usr/local/bin"
	defaultK8sImage              = "ghcr.io/tekdwn/vauban:latest"
	maxEnrollCSRPEMBytes         = 16384
)

var reSafeHostDNS = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$`)

type createEnrollmentTokenResponse struct {
	protocol.EnrollmentToken
	CAFingerprintSHA256 string `json:"ca_fingerprint_sha256"`
	PublicEnrollURL     string `json:"public_enroll_url"`
	PublicAgentURL      string `json:"public_agent_url"`
	InstallCommand      string `json:"install_command"`
	K8sCommand          string `json:"k8s_command"`
	DockerCommand       string `json:"docker_command"`
}

func computeCACertFingerprintSHA256(caPEM []byte) (string, error) {
	block, _ := pem.Decode(caPEM)
	if block == nil || block.Type != "CERTIFICATE" {
		return "", errors.New("server: CACertPEM does not contain a valid CERTIFICATE PEM block")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return "", fmt.Errorf("server: parse CACertPEM: %w", err)
	}
	sum := sha256.Sum256(cert.Raw)
	return hex.EncodeToString(sum[:]), nil
}

func validateOptionalPublicURL(raw string, requireHTTPS bool) (string, error) {
	trimmed := strings.TrimRight(strings.TrimSpace(raw), "/")
	if trimmed == "" {
		return "", nil
	}
	if protocol.ContainsShellMetacharacters(trimmed) {
		return "", errors.New("URL contains forbidden control or shell metacharacters")
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Host == "" || u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("must be a valid base URL without query or fragment")
	}
	if requireHTTPS {
		if u.Scheme != "https" {
			return "", errors.New("must use https:// scheme")
		}
	} else if u.Scheme != "http" && u.Scheme != "https" {
		return "", errors.New("must use http:// or https:// scheme")
	}
	if _, _, err := validateHostPortOrHost(u.Host); err != nil {
		return "", err
	}
	return trimmed, nil
}

func validateHostPortOrHost(rawHost string) (string, string, error) {
	trimmed := strings.TrimSpace(rawHost)
	if trimmed == "" || protocol.ContainsShellMetacharacters(trimmed) {
		return "", "", errors.New("invalid host")
	}
	var host, port string
	if h, p, err := net.SplitHostPort(trimmed); err == nil {
		host = h
		port = p
		pNum, pErr := strconv.Atoi(p)
		if pErr != nil || pNum < 1 || pNum > 65535 {
			return "", "", errors.New("invalid port")
		}
	} else {
		host = strings.Trim(trimmed, "[]")
	}
	if host == "" || len(host) > 253 {
		return "", "", errors.New("invalid hostname")
	}
	if addr, err := netip.ParseAddr(host); err == nil && addr.IsValid() {
		if addr.Zone() != "" {
			return "", "", errors.New("IPv6 zone identifiers are not permitted")
		}
		return host, port, nil
	}
	if !reSafeHostDNS.MatchString(host) {
		return "", "", errors.New("invalid DNS hostname")
	}
	return host, port, nil
}

func isEnrollBootstrapRequest(r *http.Request) bool {
	if r == nil || r.URL == nil {
		return false
	}
	p := r.URL.Path
	if p == "/api/v1/enroll" || strings.HasPrefix(p, "/api/v1/enroll/") {
		return true
	}
	if raw := r.URL.RawPath; raw == "/api/v1/enroll" || strings.HasPrefix(raw, "/api/v1/enroll/") {
		return true
	}
	return false
}

func hasPathTraversalSegment(r *http.Request) bool {
	for _, candidate := range []string{r.URL.Path, r.URL.RawPath, r.RequestURI} {
		if candidate == "" {
			continue
		}
		// Strip query string when inspecting RequestURI.
		if qIdx := strings.IndexByte(candidate, '?'); qIdx >= 0 {
			candidate = candidate[:qIdx]
		}
		lower := strings.ToLower(candidate)
		if strings.Contains(lower, "\\") || strings.Contains(lower, "%2f") || strings.Contains(lower, "%5c") || strings.Contains(lower, "%2e") {
			return true
		}
		for _, seg := range strings.Split(candidate, "/") {
			if seg == ".." || seg == "." {
				return true
			}
		}
	}
	return false
}

func (cp *ControlPlane) enrollBootstrapMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Cache-Control", "no-store")

		if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
			writeJSONError(w, http.StatusForbidden, "forbidden: agent client certificates cannot access enrollment listener")
			return
		}
		if hasPathTraversalSegment(r) {
			writeJSONError(w, http.StatusBadRequest, "invalid enrollment request path")
			return
		}

		next.ServeHTTP(w, r)
	})
}

func sha256Hex(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func generateEnrollmentSecretToken() (string, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return "vbn_" + base64.RawURLEncoding.EncodeToString(raw[:]), nil
}

func (cp *ControlPlane) derivePublicURLs(r *http.Request) (enrollURL string, agentURL string, err error) {
	var reqHost, reqPort string
	if strings.TrimSpace(r.Host) != "" {
		reqHost, reqPort, err = validateHostPortOrHost(r.Host)
		if err != nil {
			return "", "", err
		}
	}

	if cp.publicEnrollURL != "" {
		enrollURL = cp.publicEnrollURL
	} else {
		scheme := "http"
		if r.TLS != nil || cp.adminTLS != nil {
			scheme = "https"
		}
		hostForEnroll := reqHost
		portForEnroll := reqPort
		if hostForEnroll == "" {
			hostForEnroll, portForEnroll = splitListenHostPort(cp.adminAddr, "127.0.0.1", "9444")
		}
		if portForEnroll != "" {
			enrollURL = scheme + "://" + net.JoinHostPort(hostForEnroll, portForEnroll)
		} else {
			if strings.Contains(hostForEnroll, ":") {
				enrollURL = scheme + "://[" + hostForEnroll + "]"
			} else {
				enrollURL = scheme + "://" + hostForEnroll
			}
		}
	}

	if cp.publicAgentURL != "" {
		agentURL = cp.publicAgentURL
	} else {
		agentListenHost, agentPort := splitListenHostPort(cp.agentAddr, "127.0.0.1", "8443")
		hostForAgent := reqHost
		if hostForAgent == "" {
			if cp.publicEnrollURL != "" {
				if u, uErr := url.Parse(cp.publicEnrollURL); uErr == nil {
					hostForAgent = u.Hostname()
				}
			}
			if hostForAgent == "" {
				hostForAgent = agentListenHost
			}
		}
		agentURL = "https://" + net.JoinHostPort(hostForAgent, agentPort)
	}
	return enrollURL, agentURL, nil
}

func splitListenHostPort(addr, fallbackHost, fallbackPort string) (string, string) {
	trimmed := strings.TrimSpace(addr)
	if trimmed == "" {
		return fallbackHost, fallbackPort
	}
	h, p, err := net.SplitHostPort(trimmed)
	if err != nil {
		return fallbackHost, fallbackPort
	}
	h = strings.Trim(strings.TrimSpace(h), "[]")
	if h == "" || h == "0.0.0.0" || h == "::" {
		h = fallbackHost
	}
	if p == "" || p == "0" {
		p = fallbackPort
	}
	return h, p
}

// --- Admin Token Management Endpoints ---

func (cp *ControlPlane) handleAdminListEnrollTokens(w http.ResponseWriter, r *http.Request) {
	enrollURL, agentURL, err := cp.derivePublicURLs(r)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid Host header")
		return
	}

	tokens, err := cp.store.ListEnrollmentTokens(r.Context())
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to list enrollment tokens")
		return
	}
	if tokens == nil {
		tokens = []protocol.EnrollmentToken{}
	}
	for i := range tokens {
		tokens[i].RawToken = ""
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"tokens":                tokens,
		"ca_fingerprint_sha256": cp.caFingerprintSHA256,
		"public_enroll_url":     enrollURL,
		"public_agent_url":      agentURL,
	})
}

func (cp *ControlPlane) handleAdminCreateEnrollToken(w http.ResponseWriter, r *http.Request) {
	var req protocol.CreateEnrollmentTokenRequest
	if code, err := decodeJSON(w, r, &req); err != nil {
		writeJSONError(w, code, err.Error())
		return
	}
	if err := req.Validate(); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	enrollURL, agentURL, err := cp.derivePublicURLs(r)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid Host header")
		return
	}

	tokenID, err := generatePrefixedID("tok-")
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to generate token_id")
		return
	}
	rawToken, err := generateEnrollmentSecretToken()
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to generate enrollment token")
		return
	}
	tokenHash := sha256Hex(rawToken)

	readOnly := true
	if req.ReadOnly != nil {
		readOnly = *req.ReadOnly
	}
	ttlSeconds := req.TTLSeconds
	if ttlSeconds == 0 {
		ttlSeconds = defaultEnrollTokenTTLSeconds
	}
	maxUses := req.MaxUses
	if maxUses == 0 {
		maxUses = 1
	}

	now := cp.nowFn().UTC()
	tok := protocol.EnrollmentToken{
		TokenID:              tokenID,
		Role:                 req.Role,
		Platform:             req.Platform,
		AgentIDPrefix:        req.AgentIDPrefix,
		ClusterName:          req.ClusterName,
		ReadOnly:             readOnly,
		AllowedServices:      slices.Clone(req.AllowedServices),
		AllowedPackages:      slices.Clone(req.AllowedPackages),
		AllowedFirewallPorts: slices.Clone(req.AllowedFirewallPorts),
		AllowedK8sNamespaces: slices.Clone(req.AllowedK8sNamespaces),
		ExternalTarget:       req.ExternalTarget,
		IntendedPublicPorts:  slices.Clone(req.IntendedPublicPorts),
		MaxUses:              maxUses,
		Uses:                 0,
		ExpiresAt:            now.Add(time.Duration(ttlSeconds) * time.Second),
		Revoked:              false,
		CreatedAt:            now,
	}

	if err := cp.store.InsertEnrollmentToken(r.Context(), tok, tokenHash); err != nil {
		if errors.Is(err, store.ErrDuplicateID) {
			writeJSONError(w, http.StatusConflict, "duplicate enrollment token")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, "failed to persist enrollment token")
		return
	}

	tok.RawToken = rawToken
	installCmd, k8sCmd, dockerCmd := cp.buildEnrollmentCommands(tok, rawToken, enrollURL)

	writeJSON(w, http.StatusCreated, createEnrollmentTokenResponse{
		EnrollmentToken:     tok,
		CAFingerprintSHA256: cp.caFingerprintSHA256,
		PublicEnrollURL:     enrollURL,
		PublicAgentURL:      agentURL,
		InstallCommand:      installCmd,
		K8sCommand:          k8sCmd,
		DockerCommand:       dockerCmd,
	})
}

func (cp *ControlPlane) handleAdminDeleteEnrollToken(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if !protocol.IsValidIdentifier(id) {
		writeJSONError(w, http.StatusBadRequest, "invalid token_id")
		return
	}
	if err := cp.store.RevokeEnrollmentToken(r.Context(), id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeJSONError(w, http.StatusNotFound, "enrollment token not found")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, "failed to revoke enrollment token")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"deleted":  true,
		"revoked":  true,
		"token_id": id,
	})
}

func (cp *ControlPlane) buildEnrollmentCommands(tok protocol.EnrollmentToken, rawToken, enrollURL string) (installCmd, k8sCmd, dockerCmd string) {
	scriptURL := fmt.Sprintf("%s/api/v1/enroll/script?token=%s", enrollURL, url.QueryEscape(rawToken))
	installCmd = fmt.Sprintf("curl -fsSL %s | sudo sh", shellSingleQuote(scriptURL))

	if tok.Role == string(crypto.RoleStarfort) {
		k8sURL := fmt.Sprintf("%s/api/v1/enroll/k8s.yaml?token=%s", enrollURL, url.QueryEscape(rawToken))
		k8sCmd = fmt.Sprintf("kubectl apply -f %s", shellSingleQuote(k8sURL))
	}

	roleBin := roleBinaryName(tok.Role)
	enrollFlags := strings.Join(cp.buildAgentEnrollCLIArgs(tok, rawToken, enrollURL, protocol.EnrollPlatformDocker), " ")
	if roleBin == "starfort" {
		roFlag := strconv.FormatBool(tok.ReadOnly)
		caps := ""
		if !tok.ReadOnly {
			caps = " --cap-add NET_ADMIN --cap-add NET_RAW"
		}
		inner := fmt.Sprintf("/usr/local/bin/starfort enroll %s && exec /usr/local/bin/starfort -config /etc/vauban/starfort.json -read-only=%s", enrollFlags, roFlag)
		dockerCmd = fmt.Sprintf("docker run -d --name vauban-starfort --restart unless-stopped --network host%s --entrypoint /bin/sh %s -euc %s",
			caps, shellSingleQuote(cp.k8sImage), shellSingleQuote(inner))
	} else {
		inner := fmt.Sprintf("/usr/local/bin/sapper enroll %s && exec /usr/local/bin/sapper -config /etc/vauban/sapper.json", enrollFlags)
		dockerCmd = fmt.Sprintf("docker run -d --name vauban-sapper --restart unless-stopped --entrypoint /bin/sh %s -euc %s",
			shellSingleQuote(cp.k8sImage), shellSingleQuote(inner))
	}
	return installCmd, k8sCmd, dockerCmd
}

func roleBinaryName(certRole string) string {
	if certRole == string(crypto.RoleSapper) {
		return "sapper"
	}
	return "starfort"
}

func shellSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "'\"'\"'") + "'"
}

func joinUint16CSV(ports []uint16) string {
	parts := make([]string, 0, len(ports))
	for _, p := range ports {
		parts = append(parts, strconv.Itoa(int(p)))
	}
	return strings.Join(parts, ",")
}

func (cp *ControlPlane) buildAgentEnrollCLIArgs(
	tok protocol.EnrollmentToken,
	rawToken string,
	enrollURL string,
	platformOverride protocol.EnrollmentPlatform,
) []string {
	platform := tok.Platform
	if platformOverride != "" {
		platform = platformOverride
	}
	args := []string{
		"-enroll-url", shellSingleQuote(enrollURL),
		"-token", shellSingleQuote(rawToken),
		"-ca-fingerprint", shellSingleQuote(cp.caFingerprintSHA256),
	}
	if platform != "" {
		args = append(args, "-platform", shellSingleQuote(string(platform)))
	}
	if tok.Role == string(crypto.RoleStarfort) {
		if tok.ClusterName != "" {
			args = append(args, "-cluster-name", shellSingleQuote(tok.ClusterName))
		}
		if len(tok.AllowedServices) > 0 {
			args = append(args, "-allowed-services", shellSingleQuote(strings.Join(tok.AllowedServices, ",")))
		}
		if len(tok.AllowedPackages) > 0 {
			args = append(args, "-allowed-packages", shellSingleQuote(strings.Join(tok.AllowedPackages, ",")))
		}
		if len(tok.AllowedFirewallPorts) > 0 {
			args = append(args, "-allowed-firewall-ports", shellSingleQuote(joinUint16CSV(tok.AllowedFirewallPorts)))
		}
		if len(tok.AllowedK8sNamespaces) > 0 {
			args = append(args, "-allowed-k8s-namespaces", shellSingleQuote(strings.Join(tok.AllowedK8sNamespaces, ",")))
		}
	} else if tok.Role == string(crypto.RoleSapper) {
		if tok.ExternalTarget != "" {
			args = append(args, "-allowed-targets", shellSingleQuote(tok.ExternalTarget))
		}
	}
	return args
}

// --- Token-Authenticated Bootstrap Endpoints ---

func extractBootstrapToken(r *http.Request) string {
	if q := strings.TrimSpace(r.URL.Query().Get("token")); q != "" {
		return q
	}
	const bearerPrefix = "Bearer "
	if hdr := r.Header.Get("Authorization"); strings.HasPrefix(hdr, bearerPrefix) {
		return strings.TrimSpace(strings.TrimPrefix(hdr, bearerPrefix))
	}
	return ""
}

func (cp *ControlPlane) validateActiveBootstrapToken(w http.ResponseWriter, r *http.Request) (*protocol.EnrollmentToken, string, bool) {
	rawToken := extractBootstrapToken(r)
	if rawToken == "" {
		writeJSONError(w, http.StatusUnauthorized, "missing enrollment token")
		return nil, "", false
	}
	if len(rawToken) < 16 || len(rawToken) > 256 || protocol.ContainsShellMetacharacters(rawToken) {
		writeJSONError(w, http.StatusUnauthorized, "invalid enrollment token")
		return nil, "", false
	}

	tok, err := cp.store.GetEnrollmentTokenByHash(r.Context(), sha256Hex(rawToken))
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeJSONError(w, http.StatusUnauthorized, "invalid enrollment token")
			return nil, "", false
		}
		writeJSONError(w, http.StatusInternalServerError, "internal server error")
		return nil, "", false
	}

	now := cp.nowFn().UTC()
	if tok.Revoked {
		writeJSONError(w, http.StatusForbidden, "enrollment token has been revoked")
		return nil, "", false
	}
	if !now.Before(tok.ExpiresAt.UTC()) {
		writeJSONError(w, http.StatusForbidden, "enrollment token has expired")
		return nil, "", false
	}
	if tok.Uses >= tok.MaxUses {
		writeJSONError(w, http.StatusForbidden, "enrollment token maximum uses reached")
		return nil, "", false
	}
	return tok, rawToken, true
}

func (cp *ControlPlane) handleEnrollScript(w http.ResponseWriter, r *http.Request) {
	tok, rawToken, ok := cp.validateActiveBootstrapToken(w, r)
	if !ok {
		return
	}
	enrollURL, _, err := cp.derivePublicURLs(r)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid Host header")
		return
	}

	script := cp.renderEnrollShellScript(*tok, rawToken, enrollURL)
	w.Header().Set("Content-Type", "text/x-shellscript; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, script)
}

func (cp *ControlPlane) renderEnrollShellScript(tok protocol.EnrollmentToken, rawToken, enrollURL string) string {
	roleBin := roleBinaryName(tok.Role)
	sysUser := "vauban-" + roleBin
	svcName := sysUser + ".service"
	binaryURL := fmt.Sprintf("%s/api/v1/enroll/binary/%s?token=%s", enrollURL, roleBin, url.QueryEscape(rawToken))
	enrollArgs := strings.Join(cp.buildAgentEnrollCLIArgs(tok, rawToken, enrollURL, protocol.EnrollPlatformLinux), " ")

	var b strings.Builder
	b.WriteString("#!/bin/sh\n")
	b.WriteString("set -eu\n\n")
	b.WriteString("if [ \"$(id -u)\" -ne 0 ]; then\n")
	b.WriteString("  echo \"vauban-enroll: root privileges are required\" >&2\n")
	b.WriteString("  exit 1\n")
	b.WriteString("fi\n\n")

	fmt.Fprintf(&b, "SYS_USER=%s\n", shellSingleQuote(sysUser))
	fmt.Fprintf(&b, "BIN_PATH=%s\n", shellSingleQuote("/usr/local/bin/"+roleBin))
	fmt.Fprintf(&b, "BIN_URL=%s\n\n", shellSingleQuote(binaryURL))

	b.WriteString("if ! getent group \"$SYS_USER\" >/dev/null 2>&1; then\n")
	b.WriteString("  if command -v groupadd >/dev/null 2>&1; then\n")
	b.WriteString("    groupadd --system \"$SYS_USER\"\n")
	b.WriteString("  elif command -v addgroup >/dev/null 2>&1; then\n")
	b.WriteString("    addgroup -S \"$SYS_USER\"\n")
	b.WriteString("  fi\n")
	b.WriteString("fi\n")
	b.WriteString("if ! id -u \"$SYS_USER\" >/dev/null 2>&1; then\n")
	b.WriteString("  if command -v useradd >/dev/null 2>&1; then\n")
	b.WriteString("    useradd --system --gid \"$SYS_USER\" --home-dir /nonexistent --no-create-home --shell /usr/sbin/nologin \"$SYS_USER\"\n")
	b.WriteString("  elif command -v adduser >/dev/null 2>&1; then\n")
	b.WriteString("    adduser -S -D -H -G \"$SYS_USER\" -s /sbin/nologin \"$SYS_USER\"\n")
	b.WriteString("  fi\n")
	b.WriteString("fi\n\n")

	b.WriteString("install -d -m 0750 -o root -g \"$SYS_USER\" /etc/vauban\n")
	if roleBin == "starfort" {
		runOwner := "$SYS_USER"
		if !tok.ReadOnly {
			runOwner = "root"
		}
		fmt.Fprintf(&b, "install -d -m 0750 -o \"%s\" -g \"$SYS_USER\" /var/lib/vauban-starfort\n", runOwner)
	}
	b.WriteString("\n")

	b.WriteString("TMP_BIN=\"${BIN_PATH}.tmp.$$\"\n")
	b.WriteString("trap 'rm -f \"$TMP_BIN\"' EXIT\n")
	b.WriteString("if command -v curl >/dev/null 2>&1; then\n")
	b.WriteString("  curl -fsSL \"$BIN_URL\" -o \"$TMP_BIN\"\n")
	b.WriteString("elif command -v wget >/dev/null 2>&1; then\n")
	b.WriteString("  wget -qO \"$TMP_BIN\" \"$BIN_URL\"\n")
	b.WriteString("else\n")
	b.WriteString("  echo \"vauban-enroll: curl or wget is required\" >&2\n")
	b.WriteString("  exit 1\n")
	b.WriteString("fi\n")
	b.WriteString("chmod 0755 \"$TMP_BIN\"\n")
	b.WriteString("chown root:root \"$TMP_BIN\"\n")
	b.WriteString("mv -f \"$TMP_BIN\" \"$BIN_PATH\"\n\n")

	fmt.Fprintf(&b, "\"$BIN_PATH\" enroll %s\n\n", enrollArgs)

	runUser := "$SYS_USER"
	if roleBin == "starfort" && !tok.ReadOnly {
		runUser = "root"
	}
	fmt.Fprintf(&b, "chown -R \"%s:$SYS_USER\" /etc/vauban\n", runUser)
	b.WriteString("chmod 0750 /etc/vauban\n")
	b.WriteString("if [ -f /etc/vauban/client.key ]; then chmod 0600 /etc/vauban/client.key; fi\n")
	b.WriteString("for f in /etc/vauban/ca.crt /etc/vauban/client.crt /etc/vauban/admin_ed25519.pub /etc/vauban/starfort.json /etc/vauban/sapper.json; do\n")
	b.WriteString("  if [ -f \"$f\" ]; then chmod 0640 \"$f\"; fi\n")
	b.WriteString("done\n\n")

	if roleBin == "starfort" {
		b.WriteString("cat > /etc/systemd/system/vauban-starfort.service <<'EOF_UNIT'\n")
		b.WriteString(starfortBaseSystemdUnit)
		b.WriteString("EOF_UNIT\n")
		b.WriteString("chmod 0644 /etc/systemd/system/vauban-starfort.service\n")
		if !tok.ReadOnly {
			b.WriteString("install -d -m 0755 /etc/systemd/system/vauban-starfort.service.d\n")
			b.WriteString("cat > /etc/systemd/system/vauban-starfort.service.d/remediation.conf <<'EOF_DROPIN'\n")
			b.WriteString(starfortRemediationDropInUnit)
			b.WriteString("EOF_DROPIN\n")
			b.WriteString("chmod 0644 /etc/systemd/system/vauban-starfort.service.d/remediation.conf\n")
		} else {
			b.WriteString("rm -f /etc/systemd/system/vauban-starfort.service.d/remediation.conf\n")
		}
	} else {
		b.WriteString("cat > /etc/systemd/system/vauban-sapper.service <<'EOF_UNIT'\n")
		b.WriteString(sapperBaseSystemdUnit)
		b.WriteString("EOF_UNIT\n")
		b.WriteString("chmod 0644 /etc/systemd/system/vauban-sapper.service\n")
	}

	b.WriteString("\nif command -v systemctl >/dev/null 2>&1; then\n")
	b.WriteString("  systemctl daemon-reload\n")
	fmt.Fprintf(&b, "  systemctl enable --now %s\n", svcName)
	b.WriteString("fi\n")
	return b.String()
}

const starfortBaseSystemdUnit = `[Unit]
Description=Vauban Starfort Internal Defensive & Inventory Agent
Documentation=https://github.com/tekdwn/Vauban
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=vauban-starfort
Group=vauban-starfort
ExecStart=/usr/local/bin/starfort \
  -config /etc/vauban/starfort.json \
  -read-only=true
Restart=on-failure
RestartSec=5s

NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectHostname=yes
ProtectClock=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native
CapabilityBoundingSet=
AmbientCapabilities=
UMask=0077

ConfigurationDirectory=vauban
ConfigurationDirectoryMode=0750
StateDirectory=vauban-starfort
StateDirectoryMode=0750
ReadWritePaths=/var/lib/vauban-starfort -/etc/vauban

[Install]
WantedBy=multi-user.target
`

const starfortRemediationDropInUnit = `[Service]
User=root
Group=root
ExecStart=
ExecStart=/usr/local/bin/starfort \
  -config /etc/vauban/starfort.json \
  -read-only=false

NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictNamespaces=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes

RestrictAddressFamilies=
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK

CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_DAC_OVERRIDE CAP_CHOWN CAP_FOWNER CAP_SETUID CAP_SETGID CAP_KILL
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW

ReadWritePaths=/var/lib/vauban-starfort -/etc/vauban -/var/lib/dpkg -/var/lib/apt -/var/cache/apt -/var/log/apt -/var/lib/rpm -/var/lib/dnf -/var/cache/dnf /run
`

const sapperBaseSystemdUnit = `[Unit]
Description=Vauban Sapper External Non-Destructive Perimeter Auditing Agent
Documentation=https://github.com/tekdwn/Vauban
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=vauban-sapper
Group=vauban-sapper
ExecStart=/usr/local/bin/sapper \
  -config /etc/vauban/sapper.json
Restart=on-failure
RestartSec=5s

NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectHostname=yes
ProtectClock=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_INET AF_INET6
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native
CapabilityBoundingSet=
AmbientCapabilities=
UMask=0077

ConfigurationDirectory=vauban
ConfigurationDirectoryMode=0750
ReadWritePaths=-/etc/vauban

[Install]
WantedBy=multi-user.target
`

func (cp *ControlPlane) handleEnrollBinary(w http.ResponseWriter, r *http.Request) {
	roleParam := strings.TrimSpace(r.PathValue("role"))
	if strings.Contains(roleParam, "..") || strings.ContainsAny(roleParam, "/\\") {
		writeJSONError(w, http.StatusBadRequest, "invalid agent binary name")
		return
	}

	tok, _, ok := cp.validateActiveBootstrapToken(w, r)
	if !ok {
		return
	}

	var expectedRole string
	switch roleParam {
	case "starfort":
		expectedRole = string(crypto.RoleStarfort)
	case "sapper":
		expectedRole = string(crypto.RoleSapper)
	default:
		writeJSONError(w, http.StatusBadRequest, "invalid agent binary role (expected 'starfort' or 'sapper')")
		return
	}
	if tok.Role != expectedRole {
		writeJSONError(w, http.StatusForbidden, "enrollment token role does not match requested binary")
		return
	}

	absBinDir, err := filepath.Abs(cp.agentBinDir)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "agent binary directory unavailable")
		return
	}
	realBinDir, err := filepath.EvalSymlinks(absBinDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			writeJSONError(w, http.StatusNotFound, "agent binary not found")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, "agent binary directory unavailable")
		return
	}

	candidate := filepath.Join(realBinDir, roleParam)
	realTarget, err := filepath.EvalSymlinks(candidate)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			writeJSONError(w, http.StatusNotFound, "agent binary not found")
			return
		}
		writeJSONError(w, http.StatusForbidden, "agent binary rejected")
		return
	}

	rel, err := filepath.Rel(realBinDir, realTarget)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.Dir(rel) != "." {
		writeJSONError(w, http.StatusForbidden, "agent binary symlink outside agent-bin-dir rejected")
		return
	}

	info, err := os.Stat(realTarget)
	if err != nil || !info.Mode().IsRegular() {
		writeJSONError(w, http.StatusForbidden, "agent binary is not a regular file")
		return
	}

	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", roleParam))
	http.ServeFile(w, r, realTarget)
}

func (cp *ControlPlane) handleEnrollK8sYAML(w http.ResponseWriter, r *http.Request) {
	tok, rawToken, ok := cp.validateActiveBootstrapToken(w, r)
	if !ok {
		return
	}
	if tok.Role != string(crypto.RoleStarfort) {
		writeJSONError(w, http.StatusForbidden, "Kubernetes DaemonSet manifest requires a role:starfort token")
		return
	}
	enrollURL, _, err := cp.derivePublicURLs(r)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid Host header")
		return
	}

	manifest := cp.renderEnrollK8sYAML(*tok, rawToken, enrollURL)
	w.Header().Set("Content-Type", "application/yaml; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, manifest)
}

func yamlQuote(s string) string {
	escaped := strings.ReplaceAll(s, `\`, `\\`)
	escaped = strings.ReplaceAll(escaped, `"`, `\"`)
	return `"` + escaped + `"`
}

func (cp *ControlPlane) renderEnrollK8sYAML(tok protocol.EnrollmentToken, rawToken, enrollURL string) string {
	clusterName := tok.ClusterName
	if clusterName == "" {
		clusterName = "default"
	}

	initArgs := []string{
		"enroll",
		"-platform", "kubernetes",
		"-kube-enabled",
		"-cluster-name", clusterName,
		"-enroll-url", enrollURL,
		"-token", "$(VAUBAN_ENROLL_TOKEN)",
		"-ca-fingerprint", cp.caFingerprintSHA256,
	}
	if len(tok.AllowedServices) > 0 {
		initArgs = append(initArgs, "-allowed-services", strings.Join(tok.AllowedServices, ","))
	}
	if len(tok.AllowedPackages) > 0 {
		initArgs = append(initArgs, "-allowed-packages", strings.Join(tok.AllowedPackages, ","))
	}
	if len(tok.AllowedFirewallPorts) > 0 {
		initArgs = append(initArgs, "-allowed-firewall-ports", joinUint16CSV(tok.AllowedFirewallPorts))
	}
	if len(tok.AllowedK8sNamespaces) > 0 {
		initArgs = append(initArgs, "-allowed-k8s-namespaces", strings.Join(tok.AllowedK8sNamespaces, ","))
	}

	var b strings.Builder
	b.WriteString(`apiVersion: v1
kind: Namespace
metadata:
  name: vauban-system
  labels:
    app.kubernetes.io/name: vauban-starfort
    app.kubernetes.io/part-of: vauban
---
apiVersion: v1
kind: ServiceAccount
metadata:
  name: vauban-starfort
  namespace: vauban-system
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: vauban-starfort
rules:
  - apiGroups: [""]
    resources: ["pods", "services", "nodes"]
    verbs: ["get", "list", "watch"]
  - apiGroups: ["networking.k8s.io"]
    resources: ["ingresses"]
    verbs: ["get", "list", "watch"]
  - nonResourceURLs: ["/version"]
    verbs: ["get"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: vauban-starfort
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: vauban-starfort
subjects:
  - kind: ServiceAccount
    name: vauban-starfort
    namespace: vauban-system
`)

	if !tok.ReadOnly && len(tok.AllowedK8sNamespaces) > 0 {
		seenNS := make(map[string]struct{}, len(tok.AllowedK8sNamespaces))
		for _, ns := range tok.AllowedK8sNamespaces {
			if _, dup := seenNS[ns]; dup {
				continue
			}
			seenNS[ns] = struct{}{}
			fmt.Fprintf(&b, `---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: vauban-starfort-remediator
  namespace: %s
rules:
  - apiGroups: ["apps"]
    resources: ["deployments", "daemonsets", "statefulsets", "deployments/scale", "statefulsets/scale"]
    verbs: ["get", "patch"]
  - apiGroups: ["networking.k8s.io"]
    resources: ["networkpolicies"]
    verbs: ["get", "create", "update", "patch"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: vauban-starfort-remediator
  namespace: %s
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: Role
  name: vauban-starfort-remediator
subjects:
  - kind: ServiceAccount
    name: vauban-starfort
    namespace: vauban-system
`, yamlQuote(ns), yamlQuote(ns))
		}
	}

	fmt.Fprintf(&b, `---
apiVersion: v1
kind: Secret
metadata:
  name: vauban-enroll-token
  namespace: vauban-system
type: Opaque
stringData:
  VAUBAN_ENROLL_TOKEN: %s
---
apiVersion: apps/v1
kind: DaemonSet
metadata:
  name: vauban-starfort
  namespace: vauban-system
  labels:
    app.kubernetes.io/name: vauban-starfort
spec:
  selector:
    matchLabels:
      app.kubernetes.io/name: vauban-starfort
  template:
    metadata:
      labels:
        app.kubernetes.io/name: vauban-starfort
    spec:
      serviceAccountName: vauban-starfort
      automountServiceAccountToken: true
      hostNetwork: true
      dnsPolicy: ClusterFirstWithHostNet
      initContainers:
        - name: starfort-enroll
          image: %s
          command: ["/usr/local/bin/starfort"]
          args:
`, yamlQuote(rawToken), yamlQuote(cp.k8sImage))

	for _, arg := range initArgs {
		fmt.Fprintf(&b, "            - %s\n", yamlQuote(arg))
	}

	fmt.Fprintf(&b, `          env:
            - name: MY_NODE_NAME
              valueFrom:
                fieldRef:
                  fieldPath: spec.nodeName
            - name: VAUBAN_ENROLL_TOKEN
              valueFrom:
                secretKeyRef:
                  name: vauban-enroll-token
                  key: VAUBAN_ENROLL_TOKEN
          securityContext:
            allowPrivilegeEscalation: false
            capabilities:
              drop: ["ALL"]
          volumeMounts:
            - name: vauban-etc
              mountPath: /etc/vauban
            - name: vauban-state
              mountPath: /var/lib/vauban-starfort
      containers:
        - name: starfort
          image: %s
          command: ["/usr/local/bin/starfort"]
          args:
            - "-config"
            - "/etc/vauban/starfort.json"
            - %s
          env:
            - name: MY_NODE_NAME
              valueFrom:
                fieldRef:
                  fieldPath: spec.nodeName
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities:
              drop: ["ALL"]
          volumeMounts:
            - name: vauban-etc
              mountPath: /etc/vauban
            - name: vauban-state
              mountPath: /var/lib/vauban-starfort
      volumes:
        - name: vauban-etc
          emptyDir: {}
        - name: vauban-state
          emptyDir: {}
`, yamlQuote(cp.k8sImage), yamlQuote("-read-only="+strconv.FormatBool(tok.ReadOnly)))

	return b.String()
}

func (cp *ControlPlane) handleEnrollCSR(w http.ResponseWriter, r *http.Request) {
	var req protocol.EnrollCSRRequest
	if code, err := decodeJSON(w, r, &req); err != nil {
		writeJSONError(w, code, err.Error())
		return
	}
	if err := req.Validate(); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid enrollment CSR request")
		return
	}
	if len(req.CSRPEM) > maxEnrollCSRPEMBytes {
		writeJSONError(w, http.StatusBadRequest, "CSR payload exceeds maximum size")
		return
	}

	_, agentURL, err := cp.derivePublicURLs(r)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid Host header")
		return
	}

	if cp.issuingCA == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "enrollment issuing CA is not enabled on this server")
		return
	}

	now := cp.nowFn().UTC()
	tok, err := cp.store.ConsumeEnrollmentToken(r.Context(), sha256Hex(req.Token), now)
	if err != nil {
		switch {
		case errors.Is(err, store.ErrEnrollmentTokenInvalid):
			writeJSONError(w, http.StatusUnauthorized, "invalid enrollment token")
		case errors.Is(err, store.ErrEnrollmentTokenExpired):
			writeJSONError(w, http.StatusForbidden, "enrollment token has expired")
		case errors.Is(err, store.ErrEnrollmentTokenRevoked):
			writeJSONError(w, http.StatusForbidden, "enrollment token has been revoked")
		case errors.Is(err, store.ErrEnrollmentTokenExhausted):
			writeJSONError(w, http.StatusForbidden, "enrollment token maximum uses reached")
		default:
			writeJSONError(w, http.StatusInternalServerError, "internal server error")
		}
		return
	}

	agentID := applyAgentIDPrefix(req.AgentID, tok.AgentIDPrefix)
	if !protocol.IsValidIdentifier(agentID) {
		writeJSONError(w, http.StatusBadRequest, "invalid resulting agent_id")
		return
	}

	certChainPEM, leaf, err := cp.issuingCA.RenewClientCSR(
		[]byte(req.CSRPEM),
		agentID,
		crypto.CertRole(tok.Role),
		cp.renewalTTL,
	)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "CSR verification or signing failed")
		return
	}

	if err := cp.store.UpsertAgent(r.Context(), agentID, tok.Role, req.Hostname, "", now); err != nil {
		if errors.Is(err, store.ErrAgentRoleConflict) {
			writeJSONError(w, http.StatusConflict, "agent_id already registered under a different role")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, "failed to register enrolled agent")
		return
	}

	if tok.Role == string(crypto.RoleStarfort) && tok.ExternalTarget != "" {
		pol := protocol.HostExposurePolicy{
			AgentID:             agentID,
			ExternalTargets:     []string{tok.ExternalTarget},
			IntendedPublicPorts: slices.Clone(tok.IntendedPublicPorts),
			UpdatedAt:           now,
		}
		if err := cp.store.UpsertHostPolicy(r.Context(), pol); err != nil && !errors.Is(err, store.ErrPolicyTargetConflict) {
			writeJSONError(w, http.StatusInternalServerError, "failed to persist host exposure policy")
			return
		}
	}

	platform := req.Platform
	if platform == "" {
		platform = tok.Platform
	}
	targetHost := tok.ExternalTarget
	if targetHost == "" {
		targetHost = req.Hostname
	}
	cp.publishEvent(protocol.ControlPlaneEvent{
		Type:       EventAgentEnrolled,
		Timestamp:  now,
		AgentID:    agentID,
		TargetHost: targetHost,
		Detail:     fmt.Sprintf("platform=%s role=%s", platform, tok.Role),
	})

	writeJSON(w, http.StatusOK, protocol.EnrollCSRResponse{
		AgentID:             agentID,
		Role:                tok.Role,
		CertificatePEM:      string(certChainPEM),
		CACertPEM:           string(cp.caCertPEM),
		CAFingerprintSHA256: cp.caFingerprintSHA256,
		AdminEd25519PubPEM:  string(cp.adminPubPEM),
		ServerURL:           agentURL,
		ExpiresAt:           leaf.NotAfter.UTC(),
	})
}

func applyAgentIDPrefix(agentID, prefix string) string {
	trimmedPrefix := strings.TrimSpace(prefix)
	if trimmedPrefix == "" || strings.HasPrefix(agentID, trimmedPrefix) {
		return agentID
	}
	if strings.HasSuffix(trimmedPrefix, "-") || strings.HasSuffix(trimmedPrefix, "_") || strings.HasSuffix(trimmedPrefix, ".") {
		return trimmedPrefix + agentID
	}
	return trimmedPrefix + "-" + agentID
}
