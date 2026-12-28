package server

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tekdwn/Vauban/internal/correlator"
	"github.com/tekdwn/Vauban/internal/store"
	"github.com/tekdwn/Vauban/pkg/crypto"
	"github.com/tekdwn/Vauban/pkg/protocol"
)

func TestEnrollmentControlPlaneEndToEnd(t *testing.T) {
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer st.Close()

	// Build two-tier PKI: Root CA + Intermediate Issuing CA.
	rootCA, err := crypto.NewRootCA("Vauban Enroll Root CA", 24*time.Hour)
	if err != nil {
		t.Fatalf("NewRootCA: %v", err)
	}
	issuingCA, _, _, err := rootCA.IssueIntermediateCA("Vauban Enroll Issuing CA", 24*time.Hour)
	if err != nil {
		t.Fatalf("IssueIntermediateCA: %v", err)
	}
	srvIssued, err := issuingCA.IssueCertificate(crypto.IssueCertOptions{
		CommonName:  "vauban-server.internal",
		Role:        crypto.RoleServer,
		DNSNames:    []string{"vauban-server.internal", "localhost"},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
	})
	if err != nil {
		t.Fatalf("issue server cert: %v", err)
	}
	srvTLSCert, err := srvIssued.TLSCertificate()
	if err != nil {
		t.Fatalf("TLSCertificate: %v", err)
	}
	srvTLSConfig, err := crypto.BuildServerTLSConfig(rootCA.CertPool(), srvTLSCert)
	if err != nil {
		t.Fatalf("BuildServerTLSConfig: %v", err)
	}

	adminPub, adminPriv, err := crypto.GenerateEd25519KeyPair()
	if err != nil {
		t.Fatalf("GenerateEd25519KeyPair: %v", err)
	}
	adminPubPEM, err := crypto.EncodeEd25519PublicKeyPEM(adminPub)
	if err != nil {
		t.Fatalf("EncodeEd25519PublicKeyPEM: %v", err)
	}

	// Prepare temporary agentBinDir with fake starfort/sapper binaries and an outside symlink trap.
	binDir := t.TempDir()
	outsideDir := t.TempDir()
	outsideSecret := filepath.Join(outsideDir, "secret.bin")
	if err := os.WriteFile(outsideSecret, []byte("TOP-SECRET-HOST-FILE"), 0o600); err != nil {
		t.Fatalf("write outside secret: %v", err)
	}
	starfortBinContent := []byte("#!/bin/sh\necho fake-starfort-binary\n")
	if err := os.WriteFile(filepath.Join(binDir, "starfort"), starfortBinContent, 0o755); err != nil {
		t.Fatalf("write fake starfort binary: %v", err)
	}
	// Symlink sapper -> outsideSecret to verify symlink escape rejection!
	if err := os.Symlink(outsideSecret, filepath.Join(binDir, "sapper")); err != nil {
		t.Fatalf("create escaping symlink: %v", err)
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

	agentURL := "https://" + agentLn.Addr().String()
	adminURL := "http://" + adminLn.Addr().String()
	const adminToken = "enroll-suite-admin-bearer-token-2026"

	cp, err := New(Config{
		Store:              st,
		Correlator:         correlator.New(st, nil),
		AgentTLSConfig:     srvTLSConfig,
		AgentListenAddr:    agentLn.Addr().String(),
		AdminListenAddr:    adminLn.Addr().String(),
		AdminToken:         adminToken,
		ControlMode:        protocol.ControlModeActive,
		AdminEd25519Pub:    adminPub,
		AdminEd25519PubPEM: adminPubPEM,
		AdminEd25519Priv:   adminPriv,
		CACertPEM:          rootCA.CertPEM(),
		IssuingCA:          issuingCA,
		PublicAgentURL:     agentURL,
		PublicEnrollURL:    adminURL,
		AgentBinDir:        binDir,
		K8sImage:           "ghcr.io/tekdwn/vauban:v0.5.0",
		SSEKeepalive:       5 * time.Second,
	})
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	doneCh := make(chan error, 1)
	go func() {
		doneCh <- cp.ServeListeners(ctx, agentLn, adminLn)
	}()
	defer func() {
		cancel()
		<-doneCh
	}()

	httpClient := &http.Client{Timeout: 5 * time.Second}
	expectedFP := func() string {
		sum := sha256.Sum256(rootCA.Certificate().Raw)
		return hex.EncodeToString(sum[:])
	}()

	// Open SSE stream to capture EventAgentEnrolled in real time.
	sseReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, adminURL+"/api/v1/admin/events", nil)
	sseReq.Header.Set("Authorization", "Bearer "+adminToken)
	sseResp, err := httpClient.Do(sseReq)
	if err != nil {
		t.Fatalf("open SSE stream: %v", err)
	}
	defer sseResp.Body.Close()

	sseEvents := make(chan protocol.ControlPlaneEvent, 16)
	go func() {
		sc := bufio.NewScanner(sseResp.Body)
		for sc.Scan() {
			line := sc.Text()
			if strings.HasPrefix(line, "data: ") {
				var ev protocol.ControlPlaneEvent
				if json.Unmarshal([]byte(strings.TrimPrefix(line, "data: ")), &ev) == nil {
					sseEvents <- ev
				}
			}
		}
	}()

	// 1. Unauthenticated access to admin enrollment endpoints must be rejected.
	unauthResp, err := httpClient.Get(adminURL + "/api/v1/admin/enroll/tokens")
	if err != nil {
		t.Fatalf("GET unauth tokens: %v", err)
	}
	unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without admin bearer token, got %d", unauthResp.StatusCode)
	}

	// 2. Create a starfort Kubernetes/remediation enrollment token via POST /api/v1/admin/enroll/tokens.
	readOnlyFalse := false
	createBody, _ := json.Marshal(protocol.CreateEnrollmentTokenRequest{
		Role:                 "role:starfort",
		Platform:             protocol.EnrollPlatformKubernetes,
		AgentIDPrefix:        "k8s-prod",
		ClusterName:          "prod-eu",
		ReadOnly:             &readOnlyFalse,
		AllowedServices:      []string{"nginx.service"},
		AllowedFirewallPorts: []uint16{9090},
		AllowedK8sNamespaces: []string{"payments", "checkout"},
		ExternalTarget:       "k8s.vauban.example.com",
		IntendedPublicPorts:  []uint16{443},
		TTLSeconds:           1800,
		MaxUses:              1,
	})
	createReq, _ := http.NewRequest(http.MethodPost, adminURL+"/api/v1/admin/enroll/tokens", bytes.NewReader(createBody))
	createReq.Header.Set("Authorization", "Bearer "+adminToken)
	createReq.Header.Set("Content-Type", "application/json")
	createResp, err := httpClient.Do(createReq)
	if err != nil {
		t.Fatalf("POST /api/v1/admin/enroll/tokens: %v", err)
	}
	rawCreatedJSON, _ := io.ReadAll(createResp.Body)
	createResp.Body.Close()
	if createResp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 Created, got %d: %s", createResp.StatusCode, string(rawCreatedJSON))
	}

	var created createEnrollmentTokenResponse
	if err := json.Unmarshal(rawCreatedJSON, &created); err != nil {
		t.Fatalf("unmarshal createEnrollmentTokenResponse: %v", err)
	}
	if !strings.HasPrefix(created.RawToken, "vbn_") || len(created.RawToken) < 40 {
		t.Fatalf("expected vbn_ random token, got %q", created.RawToken)
	}
	if created.CAFingerprintSHA256 != expectedFP {
		t.Fatalf("CA fingerprint mismatch: got %q, want %q", created.CAFingerprintSHA256, expectedFP)
	}
	if created.PublicEnrollURL != adminURL || created.PublicAgentURL != agentURL {
		t.Fatalf("unexpected public URLs: enroll=%q agent=%q", created.PublicEnrollURL, created.PublicAgentURL)
	}
	if !strings.Contains(created.InstallCommand, "/api/v1/enroll/script?token=") ||
		!strings.Contains(created.K8sCommand, "/api/v1/enroll/k8s.yaml?token=") ||
		!strings.Contains(created.DockerCommand, "ghcr.io/tekdwn/vauban:v0.5.0") {
		t.Fatalf("missing expected helper commands: install=%q k8s=%q docker=%q",
			created.InstallCommand, created.K8sCommand, created.DockerCommand)
	}

	// 3. GET /api/v1/admin/enroll/tokens MUST NEVER expose the raw token!
	listReq, _ := http.NewRequest(http.MethodGet, adminURL+"/api/v1/admin/enroll/tokens", nil)
	listReq.Header.Set("Authorization", "Bearer "+adminToken)
	listResp, err := httpClient.Do(listReq)
	if err != nil {
		t.Fatalf("GET /api/v1/admin/enroll/tokens: %v", err)
	}
	listBodyBytes, _ := io.ReadAll(listResp.Body)
	listResp.Body.Close()
	if listResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 listing tokens, got %d", listResp.StatusCode)
	}
	if strings.Contains(string(listBodyBytes), created.RawToken) {
		t.Fatalf("SECURITY FAILURE: GET /api/v1/admin/enroll/tokens leaked raw secret token!")
	}

	// 4. Bootstrap routes bypass adminAuthMiddleware & cross-origin browser headers, validating token instead.
	// Missing/bad token -> 401.
	badScriptResp, err := httpClient.Get(adminURL + "/api/v1/enroll/script?token=vbn_invalid_unknown_token_value_0000")
	if err != nil {
		t.Fatalf("GET bad token script: %v", err)
	}
	badScriptResp.Body.Close()
	if badScriptResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unknown token on /script, got %d", badScriptResp.StatusCode)
	}

	// Valid /api/v1/enroll/script (with external Host & Origin headers to prove middleware bypass) succeeds without consuming use!
	scriptReq, _ := http.NewRequest(http.MethodGet, adminURL+"/api/v1/enroll/script?token="+created.RawToken, nil)
	scriptReq.Host = "unlisted-enroll-proxy.example.com:9444"
	scriptReq.Header.Set("Origin", "https://external.example.org")
	scriptResp, err := httpClient.Do(scriptReq)
	if err != nil {
		t.Fatalf("GET /api/v1/enroll/script: %v", err)
	}
	scriptBytes, _ := io.ReadAll(scriptResp.Body)
	scriptResp.Body.Close()
	if scriptResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on /script, got %d: %s", scriptResp.StatusCode, string(scriptBytes))
	}
	if !strings.HasPrefix(scriptResp.Header.Get("Content-Type"), "text/x-shellscript") {
		t.Fatalf("unexpected Content-Type on /script: %q", scriptResp.Header.Get("Content-Type"))
	}
	scriptText := string(scriptBytes)
	for _, needle := range []string{
		"#!/bin/sh",
		"/api/v1/enroll/binary/starfort?token=",
		"vauban-starfort",
		"enroll -enroll-url",
		"-ca-fingerprint '" + expectedFP + "'",
		"ReadWritePaths=/var/lib/vauban-starfort -/etc/vauban",
		"AF_NETLINK",
		"-read-only=false",
	} {
		if !strings.Contains(scriptText, needle) {
			t.Fatalf("expected /script output to contain %q, got:\n%s", needle, scriptText)
		}
	}

	// 5. GET /api/v1/enroll/binary/{role}: streams matching binary, rejects role mismatch, traversal, and escaping symlink!
	binResp, err := httpClient.Get(adminURL + "/api/v1/enroll/binary/starfort?token=" + created.RawToken)
	if err != nil {
		t.Fatalf("GET /binary/starfort: %v", err)
	}
	binBytes, _ := io.ReadAll(binResp.Body)
	binResp.Body.Close()
	if binResp.StatusCode != http.StatusOK || !bytes.Equal(binBytes, starfortBinContent) {
		t.Fatalf("unexpected /binary/starfort response status=%d body=%q", binResp.StatusCode, string(binBytes))
	}

	// Role mismatch: starfort token requesting sapper binary -> 403.
	mismatchResp, err := httpClient.Get(adminURL + "/api/v1/enroll/binary/sapper?token=" + created.RawToken)
	if err != nil {
		t.Fatalf("GET /binary/sapper mismatch: %v", err)
	}
	mismatchResp.Body.Close()
	if mismatchResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for role mismatch on /binary/sapper, got %d", mismatchResp.StatusCode)
	}

	// Path traversal attempts -> 400.
	for _, travPath := range []string{
		"/api/v1/enroll/binary/..%2fsecret.bin?token=" + created.RawToken,
		"/api/v1/enroll/binary/%2e%2e/secret.bin?token=" + created.RawToken,
		"/api/v1/enroll/binary/vauban-server?token=" + created.RawToken,
	} {
		trResp, err := httpClient.Get(adminURL + travPath)
		if err != nil {
			t.Fatalf("GET %s: %v", travPath, err)
		}
		trBody, _ := io.ReadAll(trResp.Body)
		trResp.Body.Close()
		if trResp.StatusCode != http.StatusBadRequest {
			t.Fatalf("expected 400 for %s, got %d (%s)", travPath, trResp.StatusCode, string(trBody))
		}
	}

	// Also create a sapper token and verify:
	// - symlink outside agentBinDir is rejected with 403
	// - /api/v1/enroll/k8s.yaml rejects sapper token with 403
	sapperCreateBody, _ := json.Marshal(protocol.CreateEnrollmentTokenRequest{
		Role:     "role:sapper",
		Platform: protocol.EnrollPlatformLinux,
	})
	sapperCreateReq, _ := http.NewRequest(http.MethodPost, adminURL+"/api/v1/admin/enroll/tokens", bytes.NewReader(sapperCreateBody))
	sapperCreateReq.Header.Set("Authorization", "Bearer "+adminToken)
	sapperCreateReq.Header.Set("Content-Type", "application/json")
	sapperCreateResp, err := httpClient.Do(sapperCreateReq)
	if err != nil {
		t.Fatalf("create sapper token: %v", err)
	}
	var sapperTok createEnrollmentTokenResponse
	_ = json.NewDecoder(sapperCreateResp.Body).Decode(&sapperTok)
	sapperCreateResp.Body.Close()

	escapeResp, err := httpClient.Get(adminURL + "/api/v1/enroll/binary/sapper?token=" + sapperTok.RawToken)
	if err != nil {
		t.Fatalf("GET escaping symlink sapper: %v", err)
	}
	escapeBody, _ := io.ReadAll(escapeResp.Body)
	escapeResp.Body.Close()
	if escapeResp.StatusCode != http.StatusForbidden || strings.Contains(string(escapeBody), "TOP-SECRET") {
		t.Fatalf("expected 403 blocking symlink escape outside agentBinDir, got %d (%s)", escapeResp.StatusCode, string(escapeBody))
	}

	sapperK8sResp, err := httpClient.Get(adminURL + "/api/v1/enroll/k8s.yaml?token=" + sapperTok.RawToken)
	if err != nil {
		t.Fatalf("GET /k8s.yaml with sapper token: %v", err)
	}
	sapperK8sResp.Body.Close()
	if sapperK8sResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for sapper token on /k8s.yaml, got %d", sapperK8sResp.StatusCode)
	}

	// 6. GET /api/v1/enroll/k8s.yaml with starfort token: verifies scoped RBAC + DaemonSet.
	k8sResp, err := httpClient.Get(adminURL + "/api/v1/enroll/k8s.yaml?token=" + created.RawToken)
	if err != nil {
		t.Fatalf("GET /api/v1/enroll/k8s.yaml: %v", err)
	}
	k8sBytes, _ := io.ReadAll(k8sResp.Body)
	k8sResp.Body.Close()
	if k8sResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on /k8s.yaml, got %d: %s", k8sResp.StatusCode, string(k8sBytes))
	}
	if !strings.HasPrefix(k8sResp.Header.Get("Content-Type"), "application/yaml") {
		t.Fatalf("unexpected Content-Type on /k8s.yaml: %q", k8sResp.Header.Get("Content-Type"))
	}
	k8sYAML := string(k8sBytes)
	for _, needle := range []string{
		"kind: Namespace\nmetadata:\n  name: vauban-system",
		"kind: ServiceAccount\nmetadata:\n  name: vauban-starfort",
		"kind: ClusterRole",
		`resources: ["pods", "services", "nodes"]`,
		`resources: ["ingresses"]`,
		`nonResourceURLs: ["/version"]`,
		"kind: Role\nmetadata:\n  name: vauban-starfort-remediator\n  namespace: \"payments\"",
		"kind: Role\nmetadata:\n  name: vauban-starfort-remediator\n  namespace: \"checkout\"",
		`resources: ["deployments", "daemonsets", "statefulsets", "deployments/scale", "statefulsets/scale"]`,
		`resources: ["networkpolicies"]`,
		"VAUBAN_ENROLL_TOKEN: \"" + created.RawToken + "\"",
		"kind: DaemonSet",
		"hostNetwork: true",
		"dnsPolicy: ClusterFirstWithHostNet",
		"fieldPath: spec.nodeName",
		`"-platform"`,
		`"kubernetes"`,
		`"-kube-enabled"`,
		`"-read-only=false"`,
	} {
		if !strings.Contains(k8sYAML, needle) {
			t.Fatalf("expected /k8s.yaml to contain %q, got:\n%s", needle, k8sYAML)
		}
	}

	// 7. POST /api/v1/enroll/csr: exchanges single-use token + real PKCS#10 CSR for 24h mTLS client cert,
	// enforces OU=role:starfort and AgentIDPrefix, registers agent & HostExposurePolicy, and emits SSE EventAgentEnrolled!
	// Even if untrusted CSR claims OU=role:sapper and CN=attacker-cn, IssuingCA binds strictly to token Role and server AgentID!
	csrPEM, keyPEM, err := crypto.GenerateClientCSR("untrusted-csr-cn", crypto.RoleSapper)
	if err != nil {
		t.Fatalf("GenerateClientCSR: %v", err)
	}
	csrReqPayload, _ := json.Marshal(protocol.EnrollCSRRequest{
		Token:    created.RawToken,
		AgentID:  "worker-01",
		CSRPEM:   string(csrPEM),
		Hostname: "worker-01.k8s.internal",
		Platform: protocol.EnrollPlatformKubernetes,
	})
	csrHTTPReq, _ := http.NewRequest(http.MethodPost, adminURL+"/api/v1/enroll/csr", bytes.NewReader(csrReqPayload))
	csrHTTPReq.Header.Set("Content-Type", "application/json")
	csrHTTPResp, err := httpClient.Do(csrHTTPReq)
	if err != nil {
		t.Fatalf("POST /api/v1/enroll/csr: %v", err)
	}
	csrRespBytes, _ := io.ReadAll(csrHTTPResp.Body)
	csrHTTPResp.Body.Close()
	if csrHTTPResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on /api/v1/enroll/csr, got %d: %s", csrHTTPResp.StatusCode, string(csrRespBytes))
	}

	var enrolled protocol.EnrollCSRResponse
	if err := json.Unmarshal(csrRespBytes, &enrolled); err != nil {
		t.Fatalf("unmarshal EnrollCSRResponse: %v", err)
	}
	if enrolled.AgentID != "k8s-prod-worker-01" || enrolled.Role != "role:starfort" {
		t.Fatalf("unexpected enrolled identity: agent_id=%q role=%q", enrolled.AgentID, enrolled.Role)
	}
	if enrolled.CAFingerprintSHA256 != expectedFP || enrolled.ServerURL != agentURL {
		t.Fatalf("unexpected trust metadata in EnrollCSRResponse: fp=%q server=%q", enrolled.CAFingerprintSHA256, enrolled.ServerURL)
	}
	if !strings.Contains(enrolled.AdminEd25519PubPEM, "BEGIN PUBLIC KEY") {
		t.Fatalf("expected AdminEd25519PubPEM in EnrollCSRResponse, got %q", enrolled.AdminEd25519PubPEM)
	}

	// Parse issued leaf certificate and verify OU=role:starfort, CN=k8s-prod-worker-01, ExtKeyUsageClientAuth.
	leafBlock, _ := pem.Decode([]byte(enrolled.CertificatePEM))
	if leafBlock == nil {
		t.Fatalf("failed to decode issued CertificatePEM")
	}
	leafCert, err := x509.ParseCertificate(leafBlock.Bytes)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	if leafCert.Subject.CommonName != "k8s-prod-worker-01" ||
		len(leafCert.Subject.OrganizationalUnit) != 1 ||
		leafCert.Subject.OrganizationalUnit[0] != "role:starfort" {
		t.Fatalf("unexpected leaf Subject: %+v", leafCert.Subject)
	}

	// Verify EventAgentEnrolled arrived on the SSE stream.
	var sawEnrolledEvent bool
	deadline := time.After(3 * time.Second)
	for !sawEnrolledEvent {
		select {
		case ev := <-sseEvents:
			if ev.Type == EventAgentEnrolled && ev.AgentID == "k8s-prod-worker-01" {
				if !strings.Contains(ev.Detail, "platform=kubernetes") || !strings.Contains(ev.Detail, "role=role:starfort") {
					t.Fatalf("unexpected EventAgentEnrolled detail: %+v", ev)
				}
				sawEnrolledEvent = true
			}
		case <-deadline:
			t.Fatalf("timed out waiting for EventAgentEnrolled SSE event")
		}
	}

	// Verify agent & HostExposurePolicy were persisted in SQLite.
	pol, err := st.GetHostPolicy(context.Background(), "k8s-prod-worker-01")
	if err != nil || len(pol.ExternalTargets) != 1 || pol.ExternalTargets[0] != "k8s.vauban.example.com" {
		t.Fatalf("expected HostExposurePolicy auto-linked from enrollment token, got pol=%+v err=%v", pol, err)
	}

	// 8. Second CSR attempt with exhausted single-use token MUST fail with 403 Forbidden!
	csrHTTPReq2, _ := http.NewRequest(http.MethodPost, adminURL+"/api/v1/enroll/csr", bytes.NewReader(csrReqPayload))
	csrHTTPReq2.Header.Set("Content-Type", "application/json")
	csrHTTPResp2, err := httpClient.Do(csrHTTPReq2)
	if err != nil {
		t.Fatalf("2nd POST /api/v1/enroll/csr: %v", err)
	}
	csrHTTPResp2.Body.Close()
	if csrHTTPResp2.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on exhausted single-use token, got %d", csrHTTPResp2.StatusCode)
	}

	// 9. Prove the newly enrolled leaf certificate chain authenticates over strict TLS 1.3 mTLS on :8443!
	enrolledKeyPair, err := tls.X509KeyPair([]byte(enrolled.CertificatePEM), keyPEM)
	if err != nil {
		t.Fatalf("tls.X509KeyPair(enrolled): %v", err)
	}
	enrolledPool := x509.NewCertPool()
	if !enrolledPool.AppendCertsFromPEM([]byte(enrolled.CACertPEM)) {
		t.Fatalf("AppendCertsFromPEM(enrolled.CACertPEM) failed")
	}
	clientTLS, err := crypto.BuildClientTLSConfig(enrolledPool, enrolledKeyPair, "vauban-server.internal")
	if err != nil {
		t.Fatalf("BuildClientTLSConfig: %v", err)
	}
	mtlsClient := &http.Client{
		Timeout:   5 * time.Second,
		Transport: &http.Transport{TLSClientConfig: clientTLS},
	}
	hbBody, _ := json.Marshal(protocol.HeartbeatRequest{
		Hostname: "worker-01.k8s.internal",
		Version:  "0.5.0",
		SentAt:   time.Now().UTC(),
	})
	hbResp, err := mtlsClient.Post(enrolled.ServerURL+"/api/v1/starfort/heartbeat", "application/json", bytes.NewReader(hbBody))
	if err != nil {
		t.Fatalf("mTLS heartbeat with enrolled cert failed: %v", err)
	}
	hbResp.Body.Close()
	if hbResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on mTLS heartbeat with enrolled cert, got %d", hbResp.StatusCode)
	}

	// 10. DELETE /api/v1/admin/enroll/tokens/{id} revokes the sapper token and blocks CSR enrollment.
	delReq, _ := http.NewRequest(http.MethodDelete, adminURL+"/api/v1/admin/enroll/tokens/"+sapperTok.TokenID, nil)
	delReq.Header.Set("Authorization", "Bearer "+adminToken)
	delResp, err := httpClient.Do(delReq)
	if err != nil {
		t.Fatalf("DELETE /api/v1/admin/enroll/tokens/{id}: %v", err)
	}
	var delPayload map[string]any
	_ = json.NewDecoder(delResp.Body).Decode(&delPayload)
	delResp.Body.Close()
	if delResp.StatusCode != http.StatusOK || delPayload["deleted"] != true || delPayload["revoked"] != true {
		t.Fatalf("unexpected DELETE response: status=%d payload=%+v", delResp.StatusCode, delPayload)
	}

	sapperCSR, _, _ := crypto.GenerateClientCSR("sapper-01", crypto.RoleSapper)
	revokedCSRBody, _ := json.Marshal(protocol.EnrollCSRRequest{
		Token:   sapperTok.RawToken,
		AgentID: "sapper-01",
		CSRPEM:  string(sapperCSR),
	})
	revokedCSRResp, err := httpClient.Post(adminURL+"/api/v1/enroll/csr", "application/json", bytes.NewReader(revokedCSRBody))
	if err != nil {
		t.Fatalf("POST /csr with revoked token: %v", err)
	}
	revokedCSRResp.Body.Close()
	if revokedCSRResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for revoked token on /csr, got %d", revokedCSRResp.StatusCode)
	}
}

func TestEnrollCSRWithoutIssuingCAReturns503(t *testing.T) {
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer st.Close()

	cp, err := New(Config{
		Store:      st,
		AdminToken: "no-issuing-ca-admin-token-1234",
		IssuingCA:  nil,
	})
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}

	ts := http.Server{Handler: cp.AdminHandler()}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	go func() { _ = ts.Serve(ln) }()
	defer ts.Close()

	csrPEM, _, _ := crypto.GenerateClientCSR("starfort-01", crypto.RoleStarfort)
	body, _ := json.Marshal(protocol.EnrollCSRRequest{
		Token:   "vbn_some_token_at_least_16_chars_long",
		AgentID: "starfort-01",
		CSRPEM:  string(csrPEM),
	})
	resp, err := http.Post("http://"+ln.Addr().String()+"/api/v1/enroll/csr", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("POST /api/v1/enroll/csr: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 Service Unavailable when IssuingCA is nil, got %d", resp.StatusCode)
	}
}
