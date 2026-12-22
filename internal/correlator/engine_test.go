package correlator

import (
	"context"
	"testing"
	"time"

	"github.com/tekdwn/Vauban/internal/store"
	"github.com/tekdwn/Vauban/pkg/crypto"
	"github.com/tekdwn/Vauban/pkg/protocol"
)

func TestInsideOutCorrelationAndAutoVerification(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer st.Close()

	now := time.Date(2026, 12, 22, 14, 0, 0, 0, time.UTC)
	eng := New(st, func() time.Time { return now })

	// 1. Configure policy: only TCP 443 is intended_public on starfort-edge-01.
	if err := st.UpsertHostPolicy(ctx, protocol.HostExposurePolicy{
		AgentID:             "starfort-edge-01",
		ExternalTargets:     []string{"edge.vauban.example.com"},
		IntendedPublicPorts: []uint16{443},
		UpdatedAt:           now,
	}); err != nil {
		t.Fatalf("UpsertHostPolicy: %v", err)
	}

	// 2. Save internal HostInventory showing both 443 (nginx) and 9090 (prometheus) listening.
	if err := st.SaveHostInventory(ctx, protocol.HostInventory{
		AgentID:     "starfort-edge-01",
		Hostname:    "edge01.internal.vauban.local",
		CollectedAt: now,
		OS:          protocol.OSMetadata{Family: "linux", Architecture: "amd64"},
		ListeningSockets: []protocol.ListeningSocket{
			{Protocol: protocol.ProtocolTCP, LocalAddress: "0.0.0.0", Port: 443, ProcessName: "nginx"},
			{Protocol: protocol.ProtocolTCP, LocalAddress: "0.0.0.0", Port: 9090, ProcessName: "prometheus"},
		},
	}); err != nil {
		t.Fatalf("SaveHostInventory: %v", err)
	}

	// 3. Save external sapper PerimeterAuditReport:
	//    - Port 443 reachable (intended) AND Port 9090 reachable (UNEXPECTED EXPOSURE!)
	//    - Port 443 negotiated TLS 1.1 + cert expiring in 6 days + missing HSTS & CSP (POSTURE DRIFT!)
	initialReport := protocol.PerimeterAuditReport{
		JobID:             "job-init-001",
		AgentID:           "sapper-vps-01",
		TargetHost:        "edge.vauban.example.com",
		OwnershipVerified: true,
		AuditedAt:         now,
		PortResults: []protocol.PortReachability{
			{Port: 443, Reachable: true, LatencyMs: 12},
			{Port: 9090, Reachable: true, LatencyMs: 13},
		},
		TLSFindings: []protocol.TLSCertificateMetadata{
			{
				Port:            443,
				ProtocolVersion: "TLS 1.1",
				Subject:         "CN=edge.vauban.example.com",
				Issuer:          "CN=Example CA",
				NotBefore:       now.Add(-80 * 24 * time.Hour),
				ExpiresAt:       now.Add(6 * 24 * time.Hour), // < 14 days
				VerifiedChain:   true,
			},
		},
		HTTPFindings: []protocol.HTTPSecurityHeaderFindings{
			{
				Port:                443,
				StatusCode:          200,
				HSTS:                protocol.HeaderCheck{Present: false},
				CSP:                 protocol.HeaderCheck{Present: false},
				XFrameOptions:       protocol.HeaderCheck{Present: true, Value: "DENY"},
				XContentTypeOptions: protocol.HeaderCheck{Present: true, Value: "nosniff"},
				ServerBannerExposed: true,
				ServerBanner:        "nginx/1.24.0",
			},
		},
	}
	if err := st.SavePerimeterReport(ctx, initialReport); err != nil {
		t.Fatalf("SavePerimeterReport initial: %v", err)
	}

	openFindings, err := eng.CorrelateAll(ctx)
	if err != nil {
		t.Fatalf("CorrelateAll initial: %v", err)
	}

	byID := make(map[string]protocol.SecurityFinding, len(openFindings))
	for _, f := range openFindings {
		byID[f.FindingID] = f
	}

	// Verify port 443 was NOT flagged for unexpected exposure, whereas port 9090 WAS flagged.
	if _, bad := byID["UNEXPECTED_EXPOSURE:edge.vauban.example.com:443"]; bad {
		t.Fatalf("port 443 is intended_public and must not be flagged as UNEXPECTED_EXPOSURE")
	}
	if f, ok := byID["UNEXPECTED_EXPOSURE:edge.vauban.example.com:9090"]; !ok || f.AgentID != "starfort-edge-01" {
		t.Fatalf("expected UNEXPECTED_EXPOSURE on port 9090 linked to starfort-edge-01, got %+v (ok=%v)", f, ok)
	}

	// Verify all three posture drift rules fired on 443.
	for _, rule := range []string{"tls_protocol", "tls_cert_expiry", "http_security_headers"} {
		id := "POSTURE_DRIFT:edge.vauban.example.com:443:" + rule
		if _, ok := byID[id]; !ok {
			t.Fatalf("expected open finding %q, got findings: %+v", id, byID)
		}
	}

	// 4. Simulate starfort completing a signed firewall remediation blocking port 9090.
	_, adminPriv, _ := crypto.GenerateEd25519KeyPair()
	fwTask := protocol.SignedRemediationTask{
		TaskID:        "task-fw-block-9090",
		TargetAgentID: "starfort-edge-01",
		Action:        protocol.ActionApplyFirewallRule,
		Parameters: protocol.ActionParameters{
			ApplyFirewallRule: &protocol.ApplyFirewallRuleParams{
				Direction:  protocol.FirewallDirectionInbound,
				Decision:   protocol.FirewallDecisionDeny,
				Protocol:   protocol.ProtocolTCP,
				SourceCIDR: "0.0.0.0/0",
				Port:       9090,
			},
		},
		IssuedAt:  now,
		ExpiresAt: now.Add(10 * time.Minute),
	}
	if err := crypto.SignRemediationTask(adminPriv, &fwTask); err != nil {
		t.Fatalf("SignRemediationTask: %v", err)
	}

	verifyJobs, err := eng.OnRemediationCompleted(ctx, fwTask, protocol.RemediationTaskResult{
		TaskID:      fwTask.TaskID,
		AgentID:     "starfort-edge-01",
		Status:      protocol.TaskStatusSucceeded,
		CompletedAt: now.Add(time.Minute),
	})
	if err != nil {
		t.Fatalf("OnRemediationCompleted: %v", err)
	}
	if len(verifyJobs) != 1 || verifyJobs[0].TargetHost != "edge.vauban.example.com" {
		t.Fatalf("expected 1 verification job for edge.vauban.example.com, got %+v", verifyJobs)
	}

	// Confirm the verification job is queued in SQLite and linked to task-fw-block-9090.
	storedJobs, err := st.ListPerimeterJobs(ctx)
	if err != nil || len(storedJobs) != 1 || storedJobs[0].TriggeredByTaskID != fwTask.TaskID {
		t.Fatalf("expected stored verification job triggered by %q, got %+v (err=%v)", fwTask.TaskID, storedJobs, err)
	}

	// 5. Submit follow-up verification report showing port 9090 closed and 443 hardened.
	verifiedAt := now.Add(2 * time.Minute)
	followupReport := protocol.PerimeterAuditReport{
		JobID:             verifyJobs[0].JobID,
		AgentID:           "sapper-vps-01",
		TargetHost:        "edge.vauban.example.com",
		OwnershipVerified: true,
		AuditedAt:         verifiedAt,
		PortResults: []protocol.PortReachability{
			{Port: 443, Reachable: true, LatencyMs: 11},
			{Port: 9090, Reachable: false, Error: "connection refused"},
		},
		TLSFindings: []protocol.TLSCertificateMetadata{
			{
				Port:            443,
				ProtocolVersion: "TLS 1.3",
				Subject:         "CN=edge.vauban.example.com",
				Issuer:          "CN=Let's Encrypt E6",
				NotBefore:       verifiedAt.Add(-time.Hour),
				ExpiresAt:       verifiedAt.Add(90 * 24 * time.Hour),
				VerifiedChain:   true,
			},
		},
		HTTPFindings: []protocol.HTTPSecurityHeaderFindings{
			{
				Port:                443,
				StatusCode:          200,
				HSTS:                protocol.HeaderCheck{Present: true, Value: "max-age=63072000; includeSubDomains"},
				CSP:                 protocol.HeaderCheck{Present: true, Value: "default-src 'self'"},
				XFrameOptions:       protocol.HeaderCheck{Present: true, Value: "DENY"},
				XContentTypeOptions: protocol.HeaderCheck{Present: true, Value: "nosniff"},
			},
		},
	}
	if err := st.SavePerimeterReport(ctx, followupReport); err != nil {
		t.Fatalf("SavePerimeterReport followup: %v", err)
	}

	remainingOpen, err := eng.CorrelateAll(ctx)
	if err != nil {
		t.Fatalf("CorrelateAll followup: %v", err)
	}
	if len(remainingOpen) != 0 {
		t.Fatalf("expected 0 open findings after verified remediation, got %+v", remainingOpen)
	}

	resolvedFindings, err := st.ListFindings(ctx, string(protocol.FindingStatusResolved))
	if err != nil || len(resolvedFindings) != 4 {
		t.Fatalf("expected 4 resolved findings, got %d (err=%v)", len(resolvedFindings), err)
	}
}
