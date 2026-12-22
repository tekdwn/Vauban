package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/tekdwn/Vauban/internal/correlator"
	"github.com/tekdwn/Vauban/internal/store"
	"github.com/tekdwn/Vauban/pkg/crypto"
	"github.com/tekdwn/Vauban/pkg/protocol"
)

type testHarness struct {
	agentBaseURL string
	adminBaseURL string
	adminToken   string
	sapperSerial string
	starfortHTTP *http.Client
	sapperHTTP   *http.Client
	adminHTTP    *http.Client
	cleanup      func()
}

func startTestControlPlane(t *testing.T) (*testHarness, *crypto.InternalCA, []byte, []byte) {
	t.Helper()

	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("store.Open(:memory:): %v", err)
	}

	ca, err := crypto.NewRootCA("Vauban Integration CA", 24*time.Hour)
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
	srvTLSCert, err := srvIssued.TLSCertificate()
	if err != nil {
		t.Fatalf("server TLSCertificate: %v", err)
	}
	srvTLSConfig, err := crypto.BuildServerTLSConfig(ca.CertPool(), srvTLSCert)
	if err != nil {
		t.Fatalf("BuildServerTLSConfig: %v", err)
	}

	starfortIssued, err := ca.IssueCertificate(crypto.IssueCertOptions{
		CommonName: "starfort-01",
		Role:       crypto.RoleStarfort,
	})
	if err != nil {
		t.Fatalf("issue starfort cert: %v", err)
	}
	starfortTLSCert, _ := starfortIssued.TLSCertificate()
	starfortClientTLS, err := crypto.BuildClientTLSConfig(ca.CertPool(), starfortTLSCert, "vauban-server.internal")
	if err != nil {
		t.Fatalf("BuildClientTLSConfig starfort: %v", err)
	}

	sapperIssued, err := ca.IssueCertificate(crypto.IssueCertOptions{
		CommonName: "sapper-01",
		Role:       crypto.RoleSapper,
	})
	if err != nil {
		t.Fatalf("issue sapper cert: %v", err)
	}
	sapperTLSCert, _ := sapperIssued.TLSCertificate()
	sapperClientTLS, err := crypto.BuildClientTLSConfig(ca.CertPool(), sapperTLSCert, "vauban-server.internal")
	if err != nil {
		t.Fatalf("BuildClientTLSConfig sapper: %v", err)
	}

	adminPub, adminPriv, err := crypto.GenerateEd25519KeyPair()
	if err != nil {
		t.Fatalf("GenerateEd25519KeyPair: %v", err)
	}

	const adminToken = "test-admin-bearer-secret"
	cp, err := New(Config{
		Store:           st,
		Correlator:      correlator.New(st, nil),
		AgentTLSConfig:  srvTLSConfig,
		AdminToken:      adminToken,
		AdminEd25519Pub: adminPub,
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

	ctx, cancel := context.WithCancel(context.Background())
	doneCh := make(chan error, 1)
	go func() {
		doneCh <- cp.ServeListeners(ctx, agentLn, adminLn)
	}()

	newClient := func(tlsCfg *tls.Config) *http.Client {
		return &http.Client{
			Timeout: 5 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig: tlsCfg,
			},
		}
	}

	h := &testHarness{
		agentBaseURL: "https://" + agentLn.Addr().String(),
		adminBaseURL: "http://" + adminLn.Addr().String(),
		adminToken:   adminToken,
		sapperSerial: crypto.CertificateSerialHex(sapperIssued.Certificate),
		starfortHTTP: newClient(starfortClientTLS),
		sapperHTTP:   newClient(sapperClientTLS),
		adminHTTP:    &http.Client{Timeout: 5 * time.Second},
		cleanup: func() {
			cancel()
			<-doneCh
			_ = st.Close()
		},
	}
	return h, ca, adminPub, adminPriv
}

func doJSONRequest(t *testing.T, client *http.Client, method, url, bearer string, body any) (int, []byte) {
	t.Helper()
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("json.Marshal request: %v", err)
		}
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, url, reader)
	if err != nil {
		t.Fatalf("http.NewRequest: %v", err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("%s %s failed: %v", method, url, err)
	}
	defer resp.Body.Close()
	respBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read response body: %v", err)
	}
	return resp.StatusCode, respBytes
}

func TestSapperCannotAccessStarfortOrAdminEndpoints(t *testing.T) {
	h, ca, _, _ := startTestControlPlane(t)
	defer h.cleanup()

	forbiddenForSapper := []struct {
		method string
		path   string
		body   any
	}{
		{method: http.MethodPost, path: "/api/v1/starfort/heartbeat", body: map[string]any{}},
		{method: http.MethodPost, path: "/api/v1/starfort/inventory", body: map[string]any{}},
		{method: http.MethodGet, path: "/api/v1/starfort/tasks"},
		{method: http.MethodPost, path: "/api/v1/starfort/tasks", body: map[string]any{}},
		{method: http.MethodGet, path: "/api/v1/admin/agents"},
		{method: http.MethodGet, path: "/api/v1/admin/inventories"},
		{method: http.MethodGet, path: "/api/v1/admin/findings"},
		{method: http.MethodPost, path: "/api/v1/admin/tasks", body: map[string]any{}},
	}

	for _, tc := range forbiddenForSapper {
		t.Run("sapper_blocked_"+tc.method+"_"+tc.path, func(t *testing.T) {
			status, body := doJSONRequest(t, h.sapperHTTP, tc.method, h.agentBaseURL+tc.path, "", tc.body)
			if status != http.StatusForbidden {
				t.Fatalf("role:sapper calling %s %s got HTTP %d (body=%s), want HTTP 403 Forbidden",
					tc.method, tc.path, status, string(body))
			}
		})
	}

	// Defense-in-depth: even if the separate admin listener were behind TLS accepting optional
	// client certs, presenting a role:sapper certificate must still yield HTTP 403 Forbidden.
	t.Run("sapper_cert_rejected_with_403_on_tls_admin_handler", func(t *testing.T) {
		st, err := store.Open(":memory:")
		if err != nil {
			t.Fatalf("store.Open: %v", err)
		}
		defer st.Close()
		cp, err := New(Config{Store: st, AdminToken: h.adminToken})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		srvIssued, err := ca.IssueCertificate(crypto.IssueCertOptions{
			CommonName:  "vauban-server.internal",
			Role:        crypto.RoleServer,
			DNSNames:    []string{"vauban-server.internal"},
			IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		})
		if err != nil {
			t.Fatalf("IssueCertificate: %v", err)
		}
		srvCert, _ := srvIssued.TLSCertificate()
		rawLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("Listen: %v", err)
		}
		tlsLn := tls.NewListener(rawLn, &tls.Config{
			MinVersion:   tls.VersionTLS13,
			ClientAuth:   tls.VerifyClientCertIfGiven,
			ClientCAs:    ca.CertPool(),
			Certificates: []tls.Certificate{srvCert},
		})
		srv := &http.Server{Handler: cp.AdminHandler()}
		defer srv.Close()
		go func() { _ = srv.Serve(tlsLn) }()

		status, body := doJSONRequest(t, h.sapperHTTP, http.MethodGet, "https://"+tlsLn.Addr().String()+"/api/v1/admin/inventories", h.adminToken, nil)
		if status != http.StatusForbidden {
			t.Fatalf("role:sapper on TLS admin handler got HTTP %d (body=%s), want HTTP 403", status, string(body))
		}
	})

	// Verify the converse as well: role:starfort cannot access /api/v1/sapper/* or /api/v1/admin/*.
	forbiddenForStarfort := []struct {
		method string
		path   string
		body   any
	}{
		{method: http.MethodGet, path: "/api/v1/sapper/jobs"},
		{method: http.MethodPost, path: "/api/v1/sapper/reports", body: map[string]any{}},
		{method: http.MethodGet, path: "/api/v1/admin/inventories"},
	}

	for _, tc := range forbiddenForStarfort {
		t.Run("starfort_blocked_"+tc.method+"_"+tc.path, func(t *testing.T) {
			status, body := doJSONRequest(t, h.starfortHTTP, tc.method, h.agentBaseURL+tc.path, "", tc.body)
			if status != http.StatusForbidden {
				t.Fatalf("role:starfort calling %s %s got HTTP %d (body=%s), want HTTP 403 Forbidden",
					tc.method, tc.path, status, string(body))
			}
		})
	}
}

func TestEndToEndControlPlaneWorkflow(t *testing.T) {
	h, _, adminPub, adminPriv := startTestControlPlane(t)
	defer h.cleanup()

	now := time.Now().UTC()

	// 1. Admin listener requires Bearer token on /api/v1/admin/* and serves embedded dashboard at /.
	status, _ := doJSONRequest(t, h.adminHTTP, http.MethodGet, h.adminBaseURL+"/api/v1/admin/agents", "", nil)
	if status != http.StatusUnauthorized {
		t.Fatalf("expected HTTP 401 on missing admin bearer token, got %d", status)
	}
	status, dashBody := doJSONRequest(t, h.adminHTTP, http.MethodGet, h.adminBaseURL+"/", "", nil)
	if status != http.StatusOK || !bytes.Contains(dashBody, []byte("Vauban")) {
		t.Fatalf("expected embedded dashboard HTML at /, got status=%d body=%q", status, string(dashBody))
	}

	// 2. Admin defines policy for starfort-01 (only port 443 is intended_public) and queues a perimeter job.
	status, body := doJSONRequest(t, h.adminHTTP, http.MethodPut, h.adminBaseURL+"/api/v1/admin/policies", h.adminToken, protocol.HostExposurePolicy{
		AgentID:             "starfort-01",
		ExternalTargets:     []string{"app.vauban.example.com"},
		IntendedPublicPorts: []uint16{443},
	})
	if status != http.StatusOK {
		t.Fatalf("PUT /api/v1/admin/policies failed: %d %s", status, string(body))
	}

	status, body = doJSONRequest(t, h.adminHTTP, http.MethodPost, h.adminBaseURL+"/api/v1/admin/jobs", h.adminToken, protocol.PerimeterAuditJob{
		JobID:            "job-e2e-001",
		TargetHost:       "app.vauban.example.com",
		Ports:            []uint16{443, 5432},
		CheckTLS:         true,
		CheckHTTPHeaders: true,
		CreatedAt:        now,
	})
	if status != http.StatusCreated {
		t.Fatalf("POST /api/v1/admin/jobs failed: %d %s", status, string(body))
	}

	// 3. starfort-01 sends heartbeat and HostInventory (443 and 5432 listening); spoofing starfort-02 is blocked.
	status, _ = doJSONRequest(t, h.starfortHTTP, http.MethodPost, h.agentBaseURL+"/api/v1/starfort/heartbeat", "", protocol.HeartbeatRequest{
		Hostname: "app01.internal.vauban.local",
		Version:  "0.2.0",
		SentAt:   now,
	})
	if status != http.StatusOK {
		t.Fatalf("POST /api/v1/starfort/heartbeat got %d", status)
	}

	spoofInv := protocol.HostInventory{
		AgentID:     "starfort-02",
		Hostname:    "app02.internal.vauban.local",
		CollectedAt: now,
		OS:          protocol.OSMetadata{Family: "linux", Architecture: "amd64"},
	}
	status, _ = doJSONRequest(t, h.starfortHTTP, http.MethodPost, h.agentBaseURL+"/api/v1/starfort/inventory", "", spoofInv)
	if status != http.StatusForbidden {
		t.Fatalf("expected HTTP 403 when starfort-01 spoofs agent_id starfort-02, got %d", status)
	}

	validInv := protocol.HostInventory{
		AgentID:     "starfort-01",
		Hostname:    "app01.internal.vauban.local",
		CollectedAt: now,
		OS:          protocol.OSMetadata{Family: "linux", Architecture: "amd64"},
		ListeningSockets: []protocol.ListeningSocket{
			{Protocol: protocol.ProtocolTCP, LocalAddress: "0.0.0.0", Port: 443, ProcessName: "nginx"},
			{Protocol: protocol.ProtocolTCP, LocalAddress: "0.0.0.0", Port: 5432, ProcessName: "postgres"},
		},
	}
	status, body = doJSONRequest(t, h.starfortHTTP, http.MethodPost, h.agentBaseURL+"/api/v1/starfort/inventory", "", validInv)
	if status != http.StatusOK {
		t.Fatalf("POST /api/v1/starfort/inventory failed: %d %s", status, string(body))
	}

	// 4. sapper-01 polls GET /api/v1/sapper/jobs and submits PerimeterAuditReport showing 5432 exposed.
	status, body = doJSONRequest(t, h.sapperHTTP, http.MethodGet, h.agentBaseURL+"/api/v1/sapper/jobs", "", nil)
	if status != http.StatusOK {
		t.Fatalf("GET /api/v1/sapper/jobs failed: %d %s", status, string(body))
	}
	var jobsResp protocol.PollPerimeterJobsResponse
	if err := json.Unmarshal(body, &jobsResp); err != nil || len(jobsResp.Jobs) != 1 {
		t.Fatalf("expected 1 leased job, got %+v (err=%v)", jobsResp, err)
	}

	status, body = doJSONRequest(t, h.sapperHTTP, http.MethodPost, h.agentBaseURL+"/api/v1/sapper/reports", "", protocol.PerimeterAuditReport{
		JobID:             "job-e2e-001",
		AgentID:           "sapper-01",
		TargetHost:        "app.vauban.example.com",
		OwnershipVerified: true,
		AuditedAt:         now,
		PortResults: []protocol.PortReachability{
			{Port: 443, Reachable: true, LatencyMs: 10},
			{Port: 5432, Reachable: true, LatencyMs: 11},
		},
		TLSFindings: []protocol.TLSCertificateMetadata{
			{
				Port:            443,
				ProtocolVersion: "TLS 1.3",
				Subject:         "CN=app.vauban.example.com",
				Issuer:          "CN=Vauban Edge CA",
				NotBefore:       now.Add(-24 * time.Hour),
				ExpiresAt:       now.Add(60 * 24 * time.Hour),
				VerifiedChain:   true,
			},
		},
		HTTPFindings: []protocol.HTTPSecurityHeaderFindings{
			{
				Port:                443,
				StatusCode:          200,
				HSTS:                protocol.HeaderCheck{Present: true, Value: "max-age=31536000"},
				CSP:                 protocol.HeaderCheck{Present: true, Value: "default-src 'self'"},
				XFrameOptions:       protocol.HeaderCheck{Present: true, Value: "DENY"},
				XContentTypeOptions: protocol.HeaderCheck{Present: true, Value: "nosniff"},
			},
		},
	})
	if status != http.StatusOK {
		t.Fatalf("POST /api/v1/sapper/reports failed: %d %s", status, string(body))
	}

	// 5. Admin inspects correlated findings: expects UNEXPECTED_EXPOSURE on port 5432.
	status, body = doJSONRequest(t, h.adminHTTP, http.MethodGet, h.adminBaseURL+"/api/v1/admin/findings?status=open", h.adminToken, nil)
	if status != http.StatusOK {
		t.Fatalf("GET /api/v1/admin/findings failed: %d %s", status, string(body))
	}
	var findingsResp struct {
		Findings []protocol.SecurityFinding `json:"findings"`
	}
	if err := json.Unmarshal(body, &findingsResp); err != nil || len(findingsResp.Findings) != 1 {
		t.Fatalf("expected 1 open finding (port 5432 exposure), got %+v (err=%v)", findingsResp, err)
	}
	if findingsResp.Findings[0].Category != protocol.FindingUnexpectedExposure || findingsResp.Findings[0].Port != 5432 {
		t.Fatalf("unexpected finding: %+v", findingsResp.Findings[0])
	}

	// 6. Offline admin signs a SignedRemediationTask blocking TCP 5432 and submits via /api/v1/admin/tasks.
	remTask := protocol.SignedRemediationTask{
		TaskID:        "task-e2e-fw-5432",
		TargetAgentID: "starfort-01",
		Action:        protocol.ActionApplyFirewallRule,
		Parameters: protocol.ActionParameters{
			ApplyFirewallRule: &protocol.ApplyFirewallRuleParams{
				Direction:  protocol.FirewallDirectionInbound,
				Decision:   protocol.FirewallDecisionDeny,
				Protocol:   protocol.ProtocolTCP,
				SourceCIDR: "0.0.0.0/0",
				Port:       5432,
			},
		},
		IssuedAt:  now.Add(-5 * time.Second),
		ExpiresAt: now.Add(15 * time.Minute),
	}
	if err := crypto.SignRemediationTask(adminPriv, &remTask); err != nil {
		t.Fatalf("SignRemediationTask: %v", err)
	}
	status, body = doJSONRequest(t, h.adminHTTP, http.MethodPost, h.adminBaseURL+"/api/v1/admin/tasks", h.adminToken, remTask)
	if status != http.StatusCreated {
		t.Fatalf("POST /api/v1/admin/tasks failed: %d %s", status, string(body))
	}

	// 7. starfort-01 polls GET /api/v1/starfort/tasks, verifies Ed25519 signature, and reports completion.
	status, body = doJSONRequest(t, h.starfortHTTP, http.MethodGet, h.agentBaseURL+"/api/v1/starfort/tasks", "", nil)
	if status != http.StatusOK {
		t.Fatalf("GET /api/v1/starfort/tasks failed: %d %s", status, string(body))
	}
	var tasksResp protocol.PollRemediationTasksResponse
	if err := json.Unmarshal(body, &tasksResp); err != nil || len(tasksResp.Tasks) != 1 {
		t.Fatalf("expected 1 remediation task for starfort-01, got %+v (err=%v)", tasksResp, err)
	}

	agentVerifier, err := crypto.NewRemediationVerifier(adminPub, crypto.WithAgentID("starfort-01"))
	if err != nil {
		t.Fatalf("NewRemediationVerifier: %v", err)
	}
	if err := agentVerifier.Verify(&tasksResp.Tasks[0]); err != nil {
		t.Fatalf("starfort local Ed25519 verification failed: %v", err)
	}

	status, body = doJSONRequest(t, h.starfortHTTP, http.MethodPost, h.agentBaseURL+"/api/v1/starfort/tasks", "", protocol.RemediationTaskResult{
		TaskID:      remTask.TaskID,
		AgentID:     "starfort-01",
		Status:      protocol.TaskStatusSucceeded,
		Detail:      "applied firewall deny rule on TCP 5432",
		CompletedAt: time.Now().UTC(),
	})
	if status != http.StatusOK {
		t.Fatalf("POST /api/v1/starfort/tasks completion failed: %d %s", status, string(body))
	}

	// 8. sapper-01 polls GET /api/v1/sapper/jobs and receives the auto-enqueued verification job!
	status, body = doJSONRequest(t, h.sapperHTTP, http.MethodGet, h.agentBaseURL+"/api/v1/sapper/jobs", "", nil)
	if status != http.StatusOK {
		t.Fatalf("GET /api/v1/sapper/jobs (verification) failed: %d %s", status, string(body))
	}
	var verifyJobsResp protocol.PollPerimeterJobsResponse
	if err := json.Unmarshal(body, &verifyJobsResp); err != nil || len(verifyJobsResp.Jobs) != 1 {
		t.Fatalf("expected 1 auto-enqueued verification job, got %+v (err=%v)", verifyJobsResp, err)
	}

	// 9. Verify admin listing endpoints and rejection of tampered pre-signed remediation tasks.
	for _, ep := range []string{
		"/api/v1/admin/agents",
		"/api/v1/admin/inventories",
		"/api/v1/admin/policies",
		"/api/v1/admin/jobs",
		"/api/v1/admin/reports",
		"/api/v1/admin/tasks",
	} {
		stCode, epBody := doJSONRequest(t, h.adminHTTP, http.MethodGet, h.adminBaseURL+ep, h.adminToken, nil)
		if stCode != http.StatusOK {
			t.Fatalf("GET %s failed: %d %s", ep, stCode, string(epBody))
		}
	}

	tampered := remTask
	tampered.TaskID = "task-e2e-tampered"
	status, _ = doJSONRequest(t, h.adminHTTP, http.MethodPost, h.adminBaseURL+"/api/v1/admin/tasks", h.adminToken, tampered)
	if status != http.StatusBadRequest {
		t.Fatalf("expected HTTP 400 on tampered pre-signed task submission, got %d", status)
	}

	// 10. Audit Regression Checks (High #1, High #2, Medium #8):
	// (a) Server refuses to construct without a strong mandatory AdminToken.
	stEmpty, _ := store.Open(":memory:")
	defer stEmpty.Close()
	if _, err := New(Config{Store: stEmpty, AdminToken: ""}); err == nil {
		t.Fatalf("expected ErrMissingAdminToken when AdminToken is empty")
	}

	// (b) DNS rebinding Host header rejected with HTTP 403 Forbidden.
	rebindReq, _ := http.NewRequest(http.MethodGet, h.adminBaseURL+"/api/v1/admin/inventories", nil)
	rebindReq.Host = "evil-dns-rebind.attacker.example"
	rebindReq.Header.Set("Authorization", "Bearer "+h.adminToken)
	rebindResp, err := h.adminHTTP.Do(rebindReq)
	if err != nil {
		t.Fatalf("rebind request failed: %v", err)
	}
	_ = rebindResp.Body.Close()
	if rebindResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected HTTP 403 on DNS-rebinding Host header, got %d", rebindResp.StatusCode)
	}

	// (c) Cross-origin Origin header and non-JSON Content-Type CSRF rejected.
	csrfOriginReq, _ := http.NewRequest(http.MethodPost, h.adminBaseURL+"/api/v1/admin/policies", bytes.NewReader([]byte(`{}`)))
	csrfOriginReq.Header.Set("Authorization", "Bearer "+h.adminToken)
	csrfOriginReq.Header.Set("Content-Type", "application/json")
	csrfOriginReq.Header.Set("Origin", "https://malicious.site.example")
	csrfOriginResp, err := h.adminHTTP.Do(csrfOriginReq)
	if err != nil {
		t.Fatalf("csrf origin request failed: %v", err)
	}
	_ = csrfOriginResp.Body.Close()
	if csrfOriginResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected HTTP 403 on cross-origin Origin header, got %d", csrfOriginResp.StatusCode)
	}

	csrfFormReq, _ := http.NewRequest(http.MethodPost, h.adminBaseURL+"/api/v1/admin/policies", bytes.NewReader([]byte(`agent_id=x`)))
	csrfFormReq.Header.Set("Authorization", "Bearer "+h.adminToken)
	csrfFormReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	csrfFormResp, err := h.adminHTTP.Do(csrfFormReq)
	if err != nil {
		t.Fatalf("csrf form request failed: %v", err)
	}
	_ = csrfFormResp.Body.Close()
	if csrfFormResp.StatusCode != http.StatusUnsupportedMediaType {
		t.Fatalf("expected HTTP 415 on non-JSON Content-Type, got %d", csrfFormResp.StatusCode)
	}

	// (d) Compromised sapper cannot submit invented job_id (404) or overwrite completed report (409).
	status, _ = doJSONRequest(t, h.sapperHTTP, http.MethodPost, h.agentBaseURL+"/api/v1/sapper/reports", "", protocol.PerimeterAuditReport{
		JobID:       "job-invented-by-rogue-sapper",
		AgentID:     "sapper-01",
		TargetHost:  "app.vauban.example.com",
		AuditedAt:   time.Now().UTC(),
		PortResults: []protocol.PortReachability{{Port: 443, Reachable: false}},
	})
	if status != http.StatusNotFound {
		t.Fatalf("expected HTTP 404 on invented sapper report job_id, got %d", status)
	}
	status, _ = doJSONRequest(t, h.sapperHTTP, http.MethodPost, h.agentBaseURL+"/api/v1/sapper/reports", "", protocol.PerimeterAuditReport{
		JobID:       "job-e2e-001",
		AgentID:     "sapper-01",
		TargetHost:  "app.vauban.example.com",
		AuditedAt:   time.Now().UTC(),
		PortResults: []protocol.PortReachability{{Port: 5432, Reachable: false}},
	})
	if status != http.StatusConflict {
		t.Fatalf("expected HTTP 409 on write-once report overwrite attempt, got %d", status)
	}

	// (e) Certificate revocation immediately locks out compromised sapper-01 with HTTP 403!
	status, body = doJSONRequest(t, h.adminHTTP, http.MethodPost, h.adminBaseURL+"/api/v1/admin/revocations", h.adminToken, map[string]string{
		"serial_hex": h.sapperSerial,
		"reason":     "compromised external VPS",
	})
	if status != http.StatusCreated {
		t.Fatalf("POST /api/v1/admin/revocations failed: %d %s", status, string(body))
	}
	status, _ = doJSONRequest(t, h.sapperHTTP, http.MethodGet, h.agentBaseURL+"/api/v1/sapper/jobs", "", nil)
	if status != http.StatusForbidden {
		t.Fatalf("expected HTTP 403 for revoked sapper certificate, got %d", status)
	}
}
