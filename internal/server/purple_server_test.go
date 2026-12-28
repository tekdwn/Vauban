package server

import (
	"bufio"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tekdwn/Vauban/internal/correlator"
	"github.com/tekdwn/Vauban/internal/store"
	"github.com/tekdwn/Vauban/pkg/crypto"
	"github.com/tekdwn/Vauban/pkg/protocol"
)

func startPurpleTestControlPlane(t *testing.T, schedInterval, sseKeepalive time.Duration) *testHarness {
	t.Helper()

	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("store.Open(:memory:): %v", err)
	}

	ca, err := crypto.NewRootCA("Vauban Purple Test CA", 24*time.Hour)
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

	_, adminPriv, err := crypto.GenerateEd25519KeyPair()
	if err != nil {
		t.Fatalf("GenerateEd25519KeyPair: %v", err)
	}

	const adminToken = "purple-suite-admin-bearer-token"
	cp, err := New(Config{
		Store:             st,
		Correlator:        correlator.New(st, nil),
		AgentTLSConfig:    srvTLSConfig,
		AdminToken:        adminToken,
		ControlMode:       protocol.ControlModeActive,
		AdminEd25519Priv:  adminPriv,
		SchedulerInterval: schedInterval,
		SSEKeepalive:      sseKeepalive,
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

	return &testHarness{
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
}

func TestSSEAuthAndLiveControlPlaneEvents(t *testing.T) {
	h := startPurpleTestControlPlane(t, 10*time.Second, 50*time.Millisecond)
	defer h.cleanup()

	// 1. Missing token -> 401; invalid token -> 403.
	status, _ := doJSONRequest(t, h.adminHTTP, http.MethodGet, h.adminBaseURL+"/api/v1/admin/events", "", nil)
	if status != http.StatusUnauthorized {
		t.Fatalf("GET /api/v1/admin/events without token got %d, want 401", status)
	}
	status, _ = doJSONRequest(t, h.adminHTTP, http.MethodGet, h.adminBaseURL+"/api/v1/admin/events", "wrong-token-value", nil)
	if status != http.StatusForbidden {
		t.Fatalf("GET /api/v1/admin/events with bad token got %d, want 403", status)
	}

	// 2. Connect authenticated SSE stream and collect events + keepalive comments.
	sseCtx, cancelSSE := context.WithCancel(context.Background())
	defer cancelSSE()

	req, err := http.NewRequestWithContext(sseCtx, http.MethodGet, h.adminBaseURL+"/api/v1/admin/events", nil)
	if err != nil {
		t.Fatalf("NewRequestWithContext: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+h.adminToken)

	sseClient := &http.Client{}
	resp, err := sseClient.Do(req)
	if err != nil {
		t.Fatalf("open SSE stream: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("SSE stream status=%d, want 200", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/event-stream") {
		t.Fatalf("unexpected SSE Content-Type %q", ct)
	}

	eventsCh := make(chan protocol.ControlPlaneEvent, 32)
	keepaliveCh := make(chan struct{}, 4)
	go func() {
		scanner := bufio.NewScanner(resp.Body)
		var sawEventHeader bool
		for scanner.Scan() {
			line := scanner.Text()
			if line == ": keepalive" {
				select {
				case keepaliveCh <- struct{}{}:
				default:
				}
				continue
			}
			if line == "event: vauban" {
				sawEventHeader = true
				continue
			}
			if sawEventHeader && strings.HasPrefix(line, "data: ") {
				sawEventHeader = false
				var ev protocol.ControlPlaneEvent
				if err := json.Unmarshal([]byte(strings.TrimPrefix(line, "data: ")), &ev); err == nil {
					eventsCh <- ev
				}
			}
		}
	}()

	// Trigger a heartbeat and a job enqueue and verify live SSE delivery.
	now := time.Now().UTC()
	status, _ = doJSONRequest(t, h.starfortHTTP, http.MethodPost, h.agentBaseURL+"/api/v1/starfort/heartbeat", "", protocol.HeartbeatRequest{
		Hostname: "sse-host.internal",
		Version:  "0.3.0",
		SentAt:   now,
	})
	if status != http.StatusOK {
		t.Fatalf("heartbeat failed: %d", status)
	}

	status, body := doJSONRequest(t, h.adminHTTP, http.MethodPost, h.adminBaseURL+"/api/v1/admin/jobs", h.adminToken, protocol.PerimeterAuditJob{
		JobID:            "job-sse-001",
		TargetHost:       "sse.vauban.example.com",
		Ports:            []uint16{22, 443},
		CheckTLS:         true,
		CheckHTTPHeaders: true,
		CheckHTTPPaths:   true,
		CheckSSH:         true,
		CreatedAt:        now,
	})
	if status != http.StatusCreated {
		t.Fatalf("POST /api/v1/admin/jobs failed: %d %s", status, string(body))
	}

	seenTypes := make(map[string]bool)
	deadline := time.After(2 * time.Second)
	for !seenTypes[EventHeartbeat] || !seenTypes[EventJobEnqueued] {
		select {
		case ev := <-eventsCh:
			seenTypes[ev.Type] = true
		case <-deadline:
			t.Fatalf("timed out waiting for SSE events; saw=%+v", seenTypes)
		}
	}

	select {
	case <-keepaliveCh:
	case <-time.After(1 * time.Second):
		t.Fatalf("timed out waiting for SSE : keepalive frame")
	}
}

func TestSchedulesCRUDAndBackgroundSchedulerTick(t *testing.T) {
	h := startPurpleTestControlPlane(t, 40*time.Millisecond, 20*time.Second)
	defer h.cleanup()

	pastDue := time.Now().UTC().Add(-time.Second)

	// 1. POST /api/v1/admin/schedules (omitting schedule_id so server generates one).
	status, body := doJSONRequest(t, h.adminHTTP, http.MethodPost, h.adminBaseURL+"/api/v1/admin/schedules", h.adminToken, map[string]any{
		"target_host":        "sched.vauban.example.com",
		"ports":              []int{22, 443},
		"interval_seconds":   120,
		"check_tls":          true,
		"check_http_headers": true,
		"check_http_paths":   true,
		"check_ssh":          true,
		"enabled":            true,
		"next_run_at":        pastDue,
	})
	if status != http.StatusCreated {
		t.Fatalf("POST /api/v1/admin/schedules got %d: %s", status, string(body))
	}
	var created protocol.AuditSchedule
	if err := json.Unmarshal(body, &created); err != nil || created.ScheduleID == "" {
		t.Fatalf("unmarshal created schedule: %+v (err=%v)", created, err)
	}

	// 2. Wait for background scheduler ticker to fire and enqueue a PerimeterAuditJob.
	var firedJob *store.PerimeterJobRecord
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		stCode, jobsBody := doJSONRequest(t, h.adminHTTP, http.MethodGet, h.adminBaseURL+"/api/v1/admin/jobs", h.adminToken, nil)
		if stCode == http.StatusOK {
			var resp struct {
				Jobs []store.PerimeterJobRecord `json:"jobs"`
			}
			_ = json.Unmarshal(jobsBody, &resp)
			for i := range resp.Jobs {
				if resp.Jobs[i].Job.TargetHost == "sched.vauban.example.com" {
					firedJob = &resp.Jobs[i]
					break
				}
			}
		}
		if firedJob != nil {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if firedJob == nil || !firedJob.Job.CheckHTTPPaths || !firedJob.Job.CheckSSH {
		t.Fatalf("expected background scheduler to enqueue job with CheckHTTPPaths & CheckSSH, got %+v", firedJob)
	}

	// 3. GET /api/v1/admin/schedules confirms last_run_at advanced.
	status, body = doJSONRequest(t, h.adminHTTP, http.MethodGet, h.adminBaseURL+"/api/v1/admin/schedules", h.adminToken, nil)
	if status != http.StatusOK {
		t.Fatalf("GET /api/v1/admin/schedules got %d: %s", status, string(body))
	}
	var listResp struct {
		Schedules []protocol.AuditSchedule `json:"schedules"`
	}
	if err := json.Unmarshal(body, &listResp); err != nil || len(listResp.Schedules) != 1 || listResp.Schedules[0].LastRunAt == nil {
		t.Fatalf("expected 1 schedule with LastRunAt populated, got %+v (err=%v)", listResp, err)
	}

	// 4. PUT /api/v1/admin/schedules/{id} updates schedule; DELETE removes it.
	status, body = doJSONRequest(t, h.adminHTTP, http.MethodPut, h.adminBaseURL+"/api/v1/admin/schedules/"+created.ScheduleID, h.adminToken, map[string]any{
		"target_host":        "sched.vauban.example.com",
		"ports":              []int{443},
		"interval_seconds":   300,
		"check_tls":          true,
		"check_http_headers": false,
		"enabled":            false,
	})
	if status != http.StatusOK {
		t.Fatalf("PUT /api/v1/admin/schedules/{id} got %d: %s", status, string(body))
	}
	var updated protocol.AuditSchedule
	if err := json.Unmarshal(body, &updated); err != nil || updated.Enabled || len(updated.Ports) != 1 {
		t.Fatalf("unexpected updated schedule: %+v (err=%v)", updated, err)
	}

	status, body = doJSONRequest(t, h.adminHTTP, http.MethodDelete, h.adminBaseURL+"/api/v1/admin/schedules/"+created.ScheduleID, h.adminToken, nil)
	if status != http.StatusOK {
		t.Fatalf("DELETE /api/v1/admin/schedules/{id} got %d: %s", status, string(body))
	}

	// 5. Dynamic sync_from_inventory schedule tracks newly opened ports automatically.
	now := time.Now().UTC()
	status, body = doJSONRequest(t, h.adminHTTP, http.MethodPut, h.adminBaseURL+"/api/v1/admin/policies", h.adminToken, protocol.HostExposurePolicy{
		AgentID:             "starfort-01",
		ExternalTargets:     []string{"dyn.vauban.example.com"},
		IntendedPublicPorts: []uint16{443},
		UpdatedAt:           now,
	})
	if status != http.StatusOK {
		t.Fatalf("PUT /api/v1/admin/policies got %d: %s", status, string(body))
	}
	status, body = doJSONRequest(t, h.starfortHTTP, http.MethodPost, h.agentBaseURL+"/api/v1/starfort/inventory", "", protocol.HostInventory{
		AgentID:     "starfort-01",
		Hostname:    "dyn-01.internal",
		CollectedAt: now,
		OS:          protocol.OSMetadata{Family: "linux", Architecture: "amd64"},
		ListeningSockets: []protocol.ListeningSocket{
			{Protocol: protocol.ProtocolTCP, LocalAddress: "0.0.0.0", Port: 22},
			{Protocol: protocol.ProtocolTCP, LocalAddress: "127.0.0.1", Port: 5432},
			{Protocol: protocol.ProtocolTCP, LocalAddress: "::", Port: 6379},
		},
	})
	if status != http.StatusAccepted && status != http.StatusOK {
		t.Fatalf("POST /api/v1/starfort/inventory got %d: %s", status, string(body))
	}
	past := now.Add(-1 * time.Second)
	status, body = doJSONRequest(t, h.adminHTTP, http.MethodPost, h.adminBaseURL+"/api/v1/admin/schedules", h.adminToken, map[string]any{
		"agent_id":            "starfort-01",
		"sync_from_inventory": true,
		"ports":               []int{8443}, // extra pinned port
		"interval_seconds":    300,
		"check_tls":           true,
		"check_http_headers":  true,
		"enabled":             true,
		"next_run_at":         past.Format(time.RFC3339Nano),
	})
	if status != http.StatusCreated {
		t.Fatalf("POST dynamic schedule got %d: %s", status, string(body))
	}
	var dynSched protocol.AuditSchedule
	if err := json.Unmarshal(body, &dynSched); err != nil {
		t.Fatalf("unmarshal dynamic schedule: %v", err)
	}
	if dynSched.TargetHost != "dyn.vauban.example.com" || !dynSched.SyncFromInventory {
		t.Fatalf("unexpected dynamic schedule: %+v", dynSched)
	}
	var dynJob *store.PerimeterJobRecord
	dynDeadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(dynDeadline) {
		stCode, jobsBody := doJSONRequest(t, h.adminHTTP, http.MethodGet, h.adminBaseURL+"/api/v1/admin/jobs", h.adminToken, nil)
		if stCode == http.StatusOK {
			var resp struct {
				Jobs []store.PerimeterJobRecord `json:"jobs"`
			}
			_ = json.Unmarshal(jobsBody, &resp)
			for i := range resp.Jobs {
				if resp.Jobs[i].Job.TargetHost == "dyn.vauban.example.com" {
					dynJob = &resp.Jobs[i]
					break
				}
			}
		}
		if dynJob != nil {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if dynJob == nil {
		t.Fatalf("expected dynamic schedule job to be enqueued")
	}
	// Expect union of non-loopback sockets (22, 6379) + policy (443) + pinned (8443), excluding loopback 5432.
	wantPorts := []uint16{22, 443, 6379, 8443}
	if len(dynJob.Job.Ports) != len(wantPorts) {
		t.Fatalf("dynamic job ports = %v, want %v", dynJob.Job.Ports, wantPorts)
	}
	for i := range wantPorts {
		if dynJob.Job.Ports[i] != wantPorts[i] {
			t.Fatalf("dynamic job ports = %v, want %v", dynJob.Job.Ports, wantPorts)
		}
	}
}

func TestWebhooksSecretRedactionHMACAndCampaignScorecardExport(t *testing.T) {
	h := startPurpleTestControlPlane(t, 10*time.Second, 20*time.Second)
	defer h.cleanup()

	const webhookSecret = "vauban-hmac-test-signing-key-99"
	type capturedDelivery struct {
		event string
		sig   string
		body  []byte
	}
	var (
		whMu       sync.Mutex
		deliveries []capturedDelivery
		deliveryCh = make(chan capturedDelivery, 16)
	)
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		_ = r.Body.Close()
		d := capturedDelivery{
			event: r.Header.Get("X-Vauban-Event"),
			sig:   r.Header.Get("X-Vauban-Signature-256"),
			body:  raw,
		}
		whMu.Lock()
		deliveries = append(deliveries, d)
		whMu.Unlock()
		deliveryCh <- d
		w.WriteHeader(http.StatusNoContent)
	}))
	defer receiver.Close()

	// 1. Create webhook with secret and verify secret is NEVER echoed in POST or GET!
	status, body := doJSONRequest(t, h.adminHTTP, http.MethodPost, h.adminBaseURL+"/api/v1/admin/webhooks", h.adminToken, protocol.AlertWebhook{
		Name:   "Purple SOC Hook",
		URL:    receiver.URL,
		Secret: webhookSecret,
		Events: []string{
			protocol.WebhookEventFindingOpened,
			protocol.WebhookEventCampaignCompleted,
		},
		Enabled: true,
	})
	if status != http.StatusCreated {
		t.Fatalf("POST /api/v1/admin/webhooks got %d: %s", status, string(body))
	}
	if strings.Contains(string(body), webhookSecret) {
		t.Fatalf("POST /api/v1/admin/webhooks leaked raw secret: %s", string(body))
	}
	var createdWH protocol.AlertWebhook
	if err := json.Unmarshal(body, &createdWH); err != nil || !createdWH.HasSecret || createdWH.Secret != "" {
		t.Fatalf("unexpected created webhook: %+v (err=%v)", createdWH, err)
	}

	status, body = doJSONRequest(t, h.adminHTTP, http.MethodGet, h.adminBaseURL+"/api/v1/admin/webhooks", h.adminToken, nil)
	if status != http.StatusOK || strings.Contains(string(body), webhookSecret) {
		t.Fatalf("GET /api/v1/admin/webhooks failed or leaked secret: %d %s", status, string(body))
	}

	// 2. POST /api/v1/admin/webhooks/{id}/test verifies X-Vauban-Event: test and HMAC-SHA256 signature.
	status, body = doJSONRequest(t, h.adminHTTP, http.MethodPost, h.adminBaseURL+"/api/v1/admin/webhooks/"+createdWH.WebhookID+"/test", h.adminToken, nil)
	if status != http.StatusOK {
		t.Fatalf("POST /api/v1/admin/webhooks/{id}/test got %d: %s", status, string(body))
	}
	var testResp struct {
		Status string `json:"status"`
		OK     bool   `json:"ok"`
	}
	if err := json.Unmarshal(body, &testResp); err != nil || !testResp.OK {
		t.Fatalf("expected webhook test ok=true, got %+v (err=%v)", testResp, err)
	}

	select {
	case d := <-deliveryCh:
		if d.event != "test" {
			t.Fatalf("expected X-Vauban-Event=test, got %q", d.event)
		}
		mac := hmac.New(sha256.New, []byte(webhookSecret))
		_, _ = mac.Write(d.body)
		wantSig := "sha256=" + hex.EncodeToString(mac.Sum(nil))
		if d.sig != wantSig {
			t.Fatalf("HMAC mismatch: got %q, want %q", d.sig, wantSig)
		}
		var parsed map[string]any
		if err := json.Unmarshal(d.body, &parsed); err != nil || parsed["text"] == "" || parsed["content"] == "" {
			t.Fatalf("expected Slack/Discord text & content fields in webhook payload, got %s", string(d.body))
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for test webhook delivery")
	}

	// 3. Seed policy + hardened HostInventory, then run a full_purple_baseline campaign!
	now := time.Now().UTC()
	status, body = doJSONRequest(t, h.adminHTTP, http.MethodPut, h.adminBaseURL+"/api/v1/admin/policies", h.adminToken, protocol.HostExposurePolicy{
		AgentID:             "starfort-01",
		ExternalTargets:     []string{"drill.vauban.example.com"},
		IntendedPublicPorts: []uint16{22, 443},
	})
	if status != http.StatusOK {
		t.Fatalf("PUT policy failed: %d %s", status, string(body))
	}

	status, body = doJSONRequest(t, h.starfortHTTP, http.MethodPost, h.agentBaseURL+"/api/v1/starfort/inventory", "", protocol.HostInventory{
		AgentID:     "starfort-01",
		Hostname:    "drill01.internal.vauban.local",
		CollectedAt: now,
		OS:          protocol.OSMetadata{Family: "linux", Architecture: "amd64"},
		ListeningSockets: []protocol.ListeningSocket{
			{Protocol: protocol.ProtocolTCP, LocalAddress: "0.0.0.0", Port: 22, ProcessName: "sshd"},
			{Protocol: protocol.ProtocolTCP, LocalAddress: "0.0.0.0", Port: 443, ProcessName: "nginx"},
			{Protocol: protocol.ProtocolTCP, LocalAddress: "127.0.0.1", Port: 5432, ProcessName: "postgres"},
		},
		Hardening: &protocol.HostHardeningPosture{
			FirewallActive:          true,
			FirewallBackendDetected: "nftables",
			PendingSecurityUpdates:  0,
			UnexpectedSUIDCount:     0,
			SSHConfig: &protocol.SSHHardeningCheck{
				PermitRootLogin:        "no",
				PasswordAuthentication: "no",
			},
		},
	})
	if status != http.StatusOK {
		t.Fatalf("POST inventory failed: %d %s", status, string(body))
	}

	// Create campaign (omitting ports & agent_id to verify policy/inventory derivation excluding loopback 5432).
	status, body = doJSONRequest(t, h.adminHTTP, http.MethodPost, h.adminBaseURL+"/api/v1/admin/campaigns", h.adminToken, map[string]any{
		"name":        "Q4 Full Purple Baseline",
		"template":    string(protocol.CampaignFullPurpleBaseline),
		"target_host": "drill.vauban.example.com",
	})
	if status != http.StatusCreated {
		t.Fatalf("POST /api/v1/admin/campaigns got %d: %s", status, string(body))
	}
	var camp protocol.PurpleCampaign
	if err := json.Unmarshal(body, &camp); err != nil || camp.Status != "running" || camp.AgentID != "starfort-01" {
		t.Fatalf("unexpected created campaign: %+v (err=%v)", camp, err)
	}
	for _, p := range camp.Ports {
		if p == 5432 {
			t.Fatalf("derived campaign ports leaked loopback 5432: %v", camp.Ports)
		}
	}

	// Sapper polls the campaign's job and submits a report with one exposed path (/.env) so finding_opened + campaign_completed fire.
	status, body = doJSONRequest(t, h.sapperHTTP, http.MethodGet, h.agentBaseURL+"/api/v1/sapper/jobs", "", nil)
	if status != http.StatusOK {
		t.Fatalf("GET /api/v1/sapper/jobs got %d: %s", status, string(body))
	}
	var jobsResp protocol.PollPerimeterJobsResponse
	if err := json.Unmarshal(body, &jobsResp); err != nil || len(jobsResp.Jobs) != 1 || jobsResp.Jobs[0].JobID != camp.JobID {
		t.Fatalf("expected campaign job leased, got %+v (err=%v)", jobsResp, err)
	}
	if !jobsResp.Jobs[0].CheckTLS || !jobsResp.Jobs[0].CheckHTTPHeaders || !jobsResp.Jobs[0].CheckHTTPPaths || !jobsResp.Jobs[0].CheckSSH {
		t.Fatalf("expected full_purple_baseline job to enable all 4 checks, got %+v", jobsResp.Jobs[0])
	}

	status, body = doJSONRequest(t, h.sapperHTTP, http.MethodPost, h.agentBaseURL+"/api/v1/sapper/reports", "", protocol.PerimeterAuditReport{
		JobID:             camp.JobID,
		AgentID:           "sapper-01",
		TargetHost:        "drill.vauban.example.com",
		OwnershipVerified: true,
		AuditedAt:         now,
		PortResults: []protocol.PortReachability{
			{Port: 22, Reachable: true, LatencyMs: 5},
			{Port: 443, Reachable: true, LatencyMs: 7},
		},
		TLSFindings: []protocol.TLSCertificateMetadata{
			{
				Port:            443,
				ProtocolVersion: "TLS 1.3",
				Subject:         "CN=drill.vauban.example.com",
				Issuer:          "CN=Vauban CA",
				NotBefore:       now.Add(-time.Hour),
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
				ExposedPaths:        []protocol.ExposedPathFinding{{Path: "/.env", StatusCode: 200}},
			},
		},
		SSHFindings: []protocol.SSHBannerMetadata{
			{Port: 22, Banner: "SSH-2.0-OpenSSH_9.6", ProtocolVersion: "2.0"},
		},
	})
	if status != http.StatusOK {
		t.Fatalf("POST /api/v1/sapper/reports got %d: %s", status, string(body))
	}

	// Wait for async finding_opened and campaign_completed webhook deliveries.
	seenEvents := make(map[string]bool)
	whDeadline := time.After(2 * time.Second)
	for !seenEvents[protocol.WebhookEventFindingOpened] || !seenEvents[protocol.WebhookEventCampaignCompleted] {
		select {
		case d := <-deliveryCh:
			seenEvents[d.event] = true
		case <-whDeadline:
			t.Fatalf("timed out waiting for async webhooks; saw=%+v", seenEvents)
		}
	}

	// 4. Verify completed campaign scorecard (9/10 checks passed => score 90) and JSON + Markdown export.
	status, body = doJSONRequest(t, h.adminHTTP, http.MethodGet, h.adminBaseURL+"/api/v1/admin/campaigns/"+camp.CampaignID+"/report", h.adminToken, nil)
	if status != http.StatusOK {
		t.Fatalf("GET campaign report (default json) got %d: %s", status, string(body))
	}
	var scored protocol.PurpleCampaign
	if err := json.Unmarshal(body, &scored); err != nil || scored.Status != "completed" || scored.Score != 90 || len(scored.Checks) != 10 {
		t.Fatalf("expected completed campaign with score=90 and 10 checks, got %+v (err=%v)", scored, err)
	}

	mdReq, _ := http.NewRequest(http.MethodGet, h.adminBaseURL+"/api/v1/admin/campaigns/"+camp.CampaignID+"/report?format=markdown", nil)
	mdReq.Header.Set("Authorization", "Bearer "+h.adminToken)
	mdResp, err := h.adminHTTP.Do(mdReq)
	if err != nil {
		t.Fatalf("GET markdown campaign report: %v", err)
	}
	mdBytes, _ := io.ReadAll(mdResp.Body)
	_ = mdResp.Body.Close()
	if mdResp.StatusCode != http.StatusOK {
		t.Fatalf("markdown export status=%d body=%s", mdResp.StatusCode, string(mdBytes))
	}
	if ct := mdResp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/markdown") {
		t.Fatalf("unexpected markdown Content-Type: %q", ct)
	}
	if disp := mdResp.Header.Get("Content-Disposition"); !strings.Contains(disp, "vauban-campaign-"+camp.CampaignID+".md") {
		t.Fatalf("unexpected Content-Disposition: %q", disp)
	}
	if !strings.Contains(string(mdBytes), "Q4 Full Purple Baseline") || !strings.Contains(string(mdBytes), "90 / 100") {
		t.Fatalf("unexpected markdown export body:\n%s", string(mdBytes))
	}

	// 5. Submit a partial report on port 80 and verify /api/v1/admin/reports merges 22+80+443 while /api/v1/admin/reports/history returns both raw reports!
	status, body = doJSONRequest(t, h.adminHTTP, http.MethodPost, h.adminBaseURL+"/api/v1/admin/jobs", h.adminToken, map[string]any{
		"job_id":      "job-partial-80",
		"target_host": "drill.vauban.example.com",
		"ports":       []int{80},
	})
	if status != http.StatusCreated {
		t.Fatalf("POST partial job got %d: %s", status, string(body))
	}
	_, _ = doJSONRequest(t, h.sapperHTTP, http.MethodGet, h.agentBaseURL+"/api/v1/sapper/jobs", "", nil)
	status, body = doJSONRequest(t, h.sapperHTTP, http.MethodPost, h.agentBaseURL+"/api/v1/sapper/reports", "", protocol.PerimeterAuditReport{
		JobID:             "job-partial-80",
		AgentID:           "sapper-01",
		TargetHost:        "drill.vauban.example.com",
		OwnershipVerified: true,
		AuditedAt:         now.Add(time.Minute),
		PortResults:       []protocol.PortReachability{{Port: 80, Reachable: true, LatencyMs: 4}},
	})
	if status != http.StatusOK {
		t.Fatalf("POST partial report got %d: %s", status, string(body))
	}

	status, body = doJSONRequest(t, h.adminHTTP, http.MethodGet, h.adminBaseURL+"/api/v1/admin/reports", h.adminToken, nil)
	if status != http.StatusOK {
		t.Fatalf("GET /api/v1/admin/reports got %d: %s", status, string(body))
	}
	var mergedResp struct {
		Reports []protocol.PerimeterAuditReport `json:"reports"`
	}
	if err := json.Unmarshal(body, &mergedResp); err != nil || len(mergedResp.Reports) != 1 || len(mergedResp.Reports[0].PortResults) != 3 {
		t.Fatalf("expected merged report to retain ports 22, 80, 443, got %+v (err=%v)", mergedResp, err)
	}

	status, body = doJSONRequest(t, h.adminHTTP, http.MethodGet, h.adminBaseURL+"/api/v1/admin/reports/history?target_host=drill.vauban.example.com&limit=5", h.adminToken, nil)
	if status != http.StatusOK {
		t.Fatalf("GET /api/v1/admin/reports/history got %d: %s", status, string(body))
	}
	var histResp struct {
		Reports []protocol.PerimeterAuditReport `json:"reports"`
	}
	if err := json.Unmarshal(body, &histResp); err != nil || len(histResp.Reports) != 2 || histResp.Reports[0].JobID != "job-partial-80" {
		t.Fatalf("expected 2 raw reports newest-first in history, got %+v (err=%v)", histResp, err)
	}

	// 6. Delete webhook cleanly.
	status, body = doJSONRequest(t, h.adminHTTP, http.MethodDelete, h.adminBaseURL+"/api/v1/admin/webhooks/"+createdWH.WebhookID, h.adminToken, nil)
	if status != http.StatusOK {
		t.Fatalf("DELETE webhook got %d: %s", status, string(body))
	}
}
