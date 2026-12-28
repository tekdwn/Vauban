package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/tekdwn/Vauban/internal/starfort/config"
	"github.com/tekdwn/Vauban/pkg/crypto"
	"github.com/tekdwn/Vauban/pkg/protocol"
)

func runEnroll(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("starfort enroll", flag.ContinueOnError)
	fs.SetOutput(stderr)

	enrollURL := fs.String("enroll-url", "", "Enrollment base URL (required, e.g. https://enroll.example.com:9444)")
	token := fs.String("token", "", "Bootstrap enrollment token (required)")
	agentIDFlag := fs.String("agent-id", "", "Agent ID (client cert CN; defaults to starfort-<node|hostname>)")
	serverURLFlag := fs.String("server-url", "", "Optional override for vauban-server mTLS URL")
	configOut := fs.String("config-out", "/etc/vauban/starfort.json", "Destination path for starfort JSON config (0640)")
	pkiDir := fs.String("pki-dir", "/etc/vauban", "Destination directory for mTLS certificates and keys (0750)")
	platformFlag := fs.String("platform", string(protocol.EnrollPlatformLinux), "Enrollment platform: linux, kubernetes, or docker")
	caFingerprint := fs.String("ca-fingerprint", "", "Optional expected Root CA SHA-256 hex fingerprint pin")
	enrollCACert := fs.String("enroll-ca-cert", "", "Optional CA certificate PEM path for HTTPS -enroll-url verification")

	allowedServices := fs.String("allowed-services", "", "Comma-separated allowlisted systemd units (e.g. nginx.service,sshd.service)")
	allowedPackages := fs.String("allowed-packages", "", "Comma-separated allowlisted packages (e.g. openssl,openssh-server)")
	allowedPorts := fs.String("allowed-firewall-ports", "", "Comma-separated allowlisted TCP/UDP ports (e.g. 22,443)")
	allowedK8sNS := fs.String("allowed-k8s-namespaces", "", "Comma-separated allowlisted Kubernetes namespaces (RFC 1123 labels)")
	kubeEnabled := fs.Bool("kube-enabled", false, "Enable pure-Go Kubernetes API posture collection and remediation")
	clusterName := fs.String("cluster-name", "", "Optional Kubernetes cluster name (RFC 1123 label)")
	kubeAPIServer := fs.String("kube-api-server", "", "Optional Kubernetes API server HTTPS URL override")
	kubeTokenPath := fs.String("kube-token-path", "", "Optional Kubernetes ServiceAccount bearer token path")
	kubeCAPath := fs.String("kube-ca-path", "", "Optional Kubernetes CA certificate bundle path")
	kubeNodeName := fs.String("kube-node-name", "", "Optional Kubernetes node name filter")
	nonceStatePath := fs.String("nonce-state-path", "/var/lib/vauban-starfort/nonces.json", "Path to persistent replay-protection nonce file")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}

	cleanEnrollURL := strings.TrimRight(strings.TrimSpace(*enrollURL), "/")
	if cleanEnrollURL == "" {
		return errors.New("-enroll-url is required")
	}
	eu, err := url.Parse(cleanEnrollURL)
	if err != nil || (eu.Scheme != "http" && eu.Scheme != "https") || eu.Host == "" {
		return fmt.Errorf("invalid -enroll-url %q (expected http:// or https:// base URL)", *enrollURL)
	}

	cleanToken := strings.TrimSpace(*token)
	if cleanToken == "" {
		return errors.New("-token is required")
	}

	platform := protocol.EnrollmentPlatform(strings.ToLower(strings.TrimSpace(*platformFlag)))
	if !platform.IsValid() {
		return fmt.Errorf("invalid -platform %q (expected linux, kubernetes, or docker)", *platformFlag)
	}

	var expectedFP string
	if strings.TrimSpace(*caFingerprint) != "" {
		expectedFP, err = normalizeSHA256Fingerprint(*caFingerprint)
		if err != nil {
			return fmt.Errorf("invalid -ca-fingerprint: %w", err)
		}
	}

	hostRaw, _ := os.Hostname()
	reqHostname := sanitizeEnrollHostname(hostRaw)

	agentID := strings.TrimSpace(*agentIDFlag)
	if agentID == "" {
		agentID = defaultEnrollAgentID("starfort", hostRaw)
	}
	if !protocol.IsValidIdentifier(agentID) {
		return fmt.Errorf("invalid -agent-id %q", agentID)
	}

	svcs := splitCSV(*allowedServices)
	pkgs := splitCSV(*allowedPackages)
	k8sNamespaces := splitCSV(*allowedK8sNS)
	fwPorts, err := parsePortCSV(*allowedPorts)
	if err != nil {
		return fmt.Errorf("invalid -allowed-firewall-ports: %w", err)
	}

	// 1 & 2. Generate ECDSA P-256 private key locally and create PKCS#10 CSR.
	csrPEM, keyPEM, err := crypto.GenerateClientCSR(agentID, crypto.RoleStarfort)
	if err != nil {
		return fmt.Errorf("generate client CSR: %w", err)
	}

	csrReq := protocol.EnrollCSRRequest{
		Token:    cleanToken,
		AgentID:  agentID,
		CSRPEM:   string(csrPEM),
		Hostname: reqHostname,
		Platform: platform,
	}
	if err := csrReq.Validate(); err != nil {
		// Retry without optional Hostname if container/OS hostname failed strict RFC 1123 validation.
		csrReq.Hostname = ""
		if err2 := csrReq.Validate(); err2 != nil {
			return err
		}
	}

	// 3. Exchange CSR with enrollment endpoint.
	resp, err := postEnrollCSR(cleanEnrollURL, strings.TrimSpace(*enrollCACert), csrReq)
	if err != nil {
		return err
	}

	// 4. Validate returned CA, CA SHA-256 fingerprint pin, and leaf certificate keypair + role.
	effectiveAgentID, err := verifyEnrollmentMaterial(resp, keyPEM, crypto.RoleStarfort, expectedFP, agentID)
	if err != nil {
		return err
	}

	if strings.TrimSpace(resp.AdminEd25519PubPEM) != "" {
		if _, err := crypto.ParseEd25519PublicKeyPEM([]byte(resp.AdminEd25519PubPEM)); err != nil {
			return fmt.Errorf("invalid admin_ed25519_pub_pem in enrollment response: %w", err)
		}
	}

	cleanPKIDir := strings.TrimSpace(*pkiDir)
	if cleanPKIDir == "" {
		return errors.New("-pki-dir cannot be empty")
	}
	cleanConfigOut := strings.TrimSpace(*configOut)
	if cleanConfigOut == "" {
		return errors.New("-config-out cannot be empty")
	}

	serverURL := strings.TrimSpace(*serverURLFlag)
	if serverURL == "" {
		serverURL = strings.TrimSpace(resp.ServerURL)
	}

	caPath := filepath.Join(cleanPKIDir, "ca.crt")
	certPath := filepath.Join(cleanPKIDir, effectiveAgentID+".crt")
	keyPath := filepath.Join(cleanPKIDir, effectiveAgentID+".key")
	adminPubPath := filepath.Join(cleanPKIDir, "admin_ed25519.pub")

	cfg := config.Config{
		ServerURL:           serverURL,
		CACertPath:          caPath,
		ClientCertPath:      certPath,
		ClientKeyPath:       keyPath,
		AdminEd25519PubPath: adminPubPath,
		NonceStatePath:      strings.TrimSpace(*nonceStatePath),
		ClusterName:         strings.TrimSpace(*clusterName),
		KubeEnabled:         *kubeEnabled,
		KubeAPIServer:       strings.TrimSpace(*kubeAPIServer),
		KubeTokenPath:       strings.TrimSpace(*kubeTokenPath),
		KubeCAPath:          strings.TrimSpace(*kubeCAPath),
		KubeNodeName:        strings.TrimSpace(*kubeNodeName),
		Allowlist: config.RemediationAllowlist{
			AllowedServices:      svcs,
			AllowedPackages:      pkgs,
			AllowedFirewallPorts: fwPorts,
			AllowedK8sNamespaces: k8sNamespaces,
		},
	}
	if err := cfg.Validate(); err != nil {
		return fmt.Errorf("validate generated starfort config: %w", err)
	}

	cfgBytes, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal starfort config: %w", err)
	}
	cfgBytes = append(cfgBytes, '\n')

	// 5. Create -pki-dir (0750) and atomically write credentials.
	if err := ensureDir0750(cleanPKIDir); err != nil {
		return fmt.Errorf("prepare pki directory %q: %w", cleanPKIDir, err)
	}
	if err := atomicWriteFilePerm(caPath, ensureTrailingNewline([]byte(resp.CACertPEM)), 0o644); err != nil {
		return fmt.Errorf("write CA certificate: %w", err)
	}
	if err := atomicWriteFilePerm(certPath, ensureTrailingNewline([]byte(resp.CertificatePEM)), 0o644); err != nil {
		return fmt.Errorf("write client certificate: %w", err)
	}
	if err := atomicWriteFilePerm(keyPath, ensureTrailingNewline(keyPEM), 0o600); err != nil {
		return fmt.Errorf("write client private key: %w", err)
	}
	if strings.TrimSpace(resp.AdminEd25519PubPEM) != "" {
		if err := atomicWriteFilePerm(adminPubPath, ensureTrailingNewline([]byte(resp.AdminEd25519PubPEM)), 0o644); err != nil {
			return fmt.Errorf("write admin Ed25519 public key: %w", err)
		}
	}

	// 6. Atomically write config JSON (0640 — NOT group-writable).
	if cfgDir := filepath.Dir(cleanConfigOut); cfgDir != "" && cfgDir != "." {
		if err := ensureDir0750(cfgDir); err != nil {
			return fmt.Errorf("prepare config directory %q: %w", cfgDir, err)
		}
	}
	if err := atomicWriteFilePerm(cleanConfigOut, cfgBytes, 0o640); err != nil {
		return fmt.Errorf("write starfort config %q: %w", cleanConfigOut, err)
	}

	fmt.Fprintf(stdout, "starfort enrolled: agent_id=%s server=%s config=%s\n",
		sanitizeLogField(effectiveAgentID), sanitizeLogField(cfg.ServerURL), sanitizeLogField(cleanConfigOut))
	return nil
}

func postEnrollCSR(baseURL, enrollCACertPath string, payload protocol.EnrollCSRRequest) (*protocol.EnrollCSRResponse, error) {
	rawReq, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}

	tr := &http.Transport{
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
		},
	}
	if enrollCACertPath != "" {
		caRaw, err := os.ReadFile(enrollCACertPath)
		if err != nil {
			return nil, fmt.Errorf("read -enroll-ca-cert %q: %w", enrollCACertPath, err)
		}
		pool, _, err := parseCAPEMAndFirstCert(caRaw)
		if err != nil {
			return nil, fmt.Errorf("parse -enroll-ca-cert %q: %w", enrollCACertPath, err)
		}
		tr.TLSClientConfig.RootCAs = pool
	}

	client := &http.Client{
		Timeout:   20 * time.Second,
		Transport: tr,
	}
	req, err := http.NewRequest(http.MethodPost, baseURL+"/api/v1/enroll/csr", bytes.NewReader(rawReq))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("POST /api/v1/enroll/csr: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return nil, fmt.Errorf("read enrollment response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("enrollment failed (HTTP %d): %s", resp.StatusCode, sanitizeLogField(strings.TrimSpace(string(body))))
	}

	var out protocol.EnrollCSRResponse
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, fmt.Errorf("decode enrollment response: %w", err)
	}
	return &out, nil
}

func verifyEnrollmentMaterial(
	resp *protocol.EnrollCSRResponse,
	keyPEM []byte,
	expectedRole crypto.CertRole,
	expectedPinHex string,
	fallbackAgentID string,
) (string, error) {
	if resp == nil {
		return "", errors.New("empty enrollment response")
	}
	if strings.TrimSpace(resp.CACertPEM) == "" {
		return "", errors.New("enrollment response missing ca_cert_pem")
	}
	if strings.TrimSpace(resp.CertificatePEM) == "" {
		return "", errors.New("enrollment response missing certificate_pem")
	}
	if strings.TrimSpace(resp.CAFingerprintSHA256) == "" {
		return "", errors.New("enrollment response missing ca_fingerprint_sha256")
	}

	rootPool, rootCert, err := parseCAPEMAndFirstCert([]byte(resp.CACertPEM))
	if err != nil {
		return "", fmt.Errorf("invalid ca_cert_pem in enrollment response: %w", err)
	}

	sum := sha256.Sum256(rootCert.Raw)
	actualFPHex := hex.EncodeToString(sum[:])

	reportedFPHex, err := normalizeSHA256Fingerprint(resp.CAFingerprintSHA256)
	if err != nil {
		return "", fmt.Errorf("invalid ca_fingerprint_sha256 in enrollment response: %w", err)
	}
	if subtle.ConstantTimeCompare([]byte(reportedFPHex), []byte(actualFPHex)) != 1 {
		return "", fmt.Errorf("enrollment response ca_fingerprint_sha256 (%s) does not match ca_cert_pem DER SHA-256 (%s)", reportedFPHex, actualFPHex)
	}

	if expectedPinHex != "" && subtle.ConstantTimeCompare([]byte(expectedPinHex), []byte(actualFPHex)) != 1 {
		return "", fmt.Errorf("CA SHA-256 fingerprint mismatch: expected %s, server returned %s", expectedPinHex, actualFPHex)
	}

	pair, err := tls.X509KeyPair([]byte(resp.CertificatePEM), keyPEM)
	if err != nil {
		return "", fmt.Errorf("issued certificate does not match local ECDSA private key: %w", err)
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return "", fmt.Errorf("parse issued leaf certificate: %w", err)
	}
	if _, err := crypto.AuthorizeCertRole(leaf, expectedRole); err != nil {
		return "", fmt.Errorf("issued certificate role mismatch (expected %s): %w", expectedRole, err)
	}

	interPool := x509.NewCertPool()
	for _, der := range pair.Certificate[1:] {
		if ic, parseErr := x509.ParseCertificate(der); parseErr == nil {
			interPool.AddCert(ic)
		}
	}
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots:         rootPool,
		Intermediates: interPool,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); err != nil {
		return "", fmt.Errorf("issued leaf certificate failed chain verification against CA: %w", err)
	}

	effectiveAgentID := strings.TrimSpace(leaf.Subject.CommonName)
	if effectiveAgentID == "" {
		effectiveAgentID = strings.TrimSpace(resp.AgentID)
	}
	if effectiveAgentID == "" {
		effectiveAgentID = fallbackAgentID
	}
	if !protocol.IsValidIdentifier(effectiveAgentID) {
		return "", fmt.Errorf("issued certificate carries invalid CommonName/agent_id %q", effectiveAgentID)
	}
	return effectiveAgentID, nil
}

func parseCAPEMAndFirstCert(raw []byte) (*x509.CertPool, *x509.Certificate, error) {
	pool := x509.NewCertPool()
	var first *x509.Certificate
	rest := raw
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, nil, err
		}
		if first == nil {
			first = cert
		}
		pool.AddCert(cert)
	}
	if first == nil {
		return nil, nil, errors.New("no CERTIFICATE PEM block found")
	}
	return pool, first, nil
}

func normalizeSHA256Fingerprint(raw string) (string, error) {
	s := strings.ToLower(strings.TrimSpace(raw))
	s = strings.TrimPrefix(s, "sha256:")
	s = strings.TrimPrefix(s, "sha256=")
	var b strings.Builder
	b.Grow(64)
	for i := 0; i < len(s); i++ {
		ch := s[i]
		switch ch {
		case ':', ' ', '\t', '-':
			continue
		default:
			b.WriteByte(ch)
		}
	}
	cleaned := b.String()
	if len(cleaned) != 64 {
		return "", fmt.Errorf("expected 64 hex characters (32-byte SHA-256), got %d", len(cleaned))
	}
	if _, err := hex.DecodeString(cleaned); err != nil {
		return "", err
	}
	return cleaned, nil
}

func defaultEnrollAgentID(prefix, osHost string) string {
	candidate := strings.TrimSpace(os.Getenv("MY_NODE_NAME"))
	if candidate == "" {
		candidate = strings.TrimSpace(os.Getenv("HOSTNAME"))
	}
	if candidate == "" {
		candidate = strings.TrimSpace(osHost)
	}
	sanitized := sanitizeIdentifierToken(candidate)
	if sanitized == "" {
		sanitized = "node"
	}
	if strings.HasPrefix(sanitized, prefix+"-") && len(sanitized) >= 2 {
		if len(sanitized) > 128 {
			return strings.TrimRight(sanitized[:128], "-._")
		}
		return sanitized
	}
	id := prefix + "-" + sanitized
	if len(id) > 128 {
		id = strings.TrimRight(id[:128], "-._")
	}
	return id
}

func sanitizeIdentifierToken(raw string) string {
	var b strings.Builder
	prevDash := false
	for _, r := range strings.ToLower(strings.TrimSpace(raw)) {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '.':
			b.WriteRune(r)
			prevDash = false
		default:
			if !prevDash && b.Len() > 0 {
				b.WriteByte('-')
				prevDash = true
			}
		}
	}
	return strings.Trim(b.String(), "-._")
}

func sanitizeEnrollHostname(raw string) string {
	h := strings.ToLower(strings.TrimSpace(raw))
	h = strings.ReplaceAll(h, "_", "-")
	h = strings.Trim(h, ".-")
	return h
}

func splitCSV(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	var out []string
	seen := make(map[string]struct{})
	for _, part := range strings.Split(raw, ",") {
		v := strings.TrimSpace(part)
		if v == "" {
			continue
		}
		if _, dup := seen[v]; !dup {
			seen[v] = struct{}{}
			out = append(out, v)
		}
	}
	return out
}

func parsePortCSV(raw string) ([]uint16, error) {
	items := splitCSV(raw)
	if len(items) == 0 {
		return nil, nil
	}
	out := make([]uint16, 0, len(items))
	seen := make(map[uint16]struct{}, len(items))
	for _, item := range items {
		n, err := strconv.ParseUint(item, 10, 16)
		if err != nil || n == 0 {
			return nil, fmt.Errorf("invalid port %q (expected 1..65535)", item)
		}
		p := uint16(n)
		if _, dup := seen[p]; !dup {
			seen[p] = struct{}{}
			out = append(out, p)
		}
	}
	return out, nil
}

func ensureDir0750(dir string) error {
	if info, err := os.Stat(dir); err == nil && info.IsDir() {
		return nil
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	return os.Chmod(dir, 0o750)
}

func atomicWriteFilePerm(dstPath string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(dstPath)
	f, err := os.CreateTemp(dir, ".vauban-enroll-*")
	if err != nil {
		return err
	}
	tmpPath := f.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Chmod(perm); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmpPath, perm); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, dstPath); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func ensureTrailingNewline(b []byte) []byte {
	if len(b) == 0 || b[len(b)-1] == '\n' {
		return b
	}
	out := make([]byte, len(b)+1)
	copy(out, b)
	out[len(b)] = '\n'
	return out
}

func sanitizeLogField(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) {
			return ' '
		}
		return r
	}, s)
}
