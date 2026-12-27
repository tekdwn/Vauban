package correlator

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/tekdwn/Vauban/internal/store"
	"github.com/tekdwn/Vauban/pkg/crypto"
	"github.com/tekdwn/Vauban/pkg/protocol"
)

func submitAuthorizedReport(t *testing.T, ctx context.Context, st *store.Store, sapperID string, rep protocol.PerimeterAuditReport, now time.Time) {
	t.Helper()
	var ports []uint16
	for _, pr := range rep.PortResults {
		ports = append(ports, pr.Port)
	}
	job := protocol.PerimeterAuditJob{
		JobID:            rep.JobID,
		TargetHost:       rep.TargetHost,
		Ports:            ports,
		CheckTLS:         len(rep.TLSFindings) > 0,
		CheckHTTPHeaders: len(rep.HTTPFindings) > 0,
		CreatedAt:        now,
	}
	// Enqueue only if not already enqueued (e.g., auto-verification job is already queued).
	_ = st.EnqueuePerimeterJob(ctx, job, "")
	claimed, err := st.ClaimPerimeterJobs(ctx, sapperID, 2, now)
	if err != nil || len(claimed) == 0 {
		t.Fatalf("ClaimPerimeterJobs(%s): claimed=%+v err=%v", rep.JobID, claimed, err)
	}
	if err := st.SavePerimeterReport(ctx, rep, now); err != nil {
		t.Fatalf("SavePerimeterReport(%s): %v", rep.JobID, err)
	}
}

func TestInsideOutCorrelationAutoVerificationAndAntiSpoofing(t *testing.T) {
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

	// 2. Save internal HostInventory showing 443 (nginx), 9090 (prometheus), AND loopback 5432 (postgres).
	if err := st.SaveHostInventory(ctx, protocol.HostInventory{
		AgentID:     "starfort-edge-01",
		Hostname:    "edge01.internal.vauban.local",
		CollectedAt: now,
		OS:          protocol.OSMetadata{Family: "linux", Architecture: "amd64"},
		ListeningSockets: []protocol.ListeningSocket{
			{Protocol: protocol.ProtocolTCP, LocalAddress: "0.0.0.0", Port: 443, ProcessName: "nginx"},
			{Protocol: protocol.ProtocolTCP, LocalAddress: "0.0.0.0", Port: 9090, ProcessName: "prometheus"},
			{Protocol: protocol.ProtocolTCP, LocalAddress: "127.0.0.1", Port: 5432, ProcessName: "postgres"},
		},
	}); err != nil {
		t.Fatalf("SaveHostInventory: %v", err)
	}

	// Medium #7 regression: a compromised rogue starfort claiming edge.vauban.example.com as its
	// hostname with zero sockets must NOT hijack correlation or suppress port 9090 exposure!
	if err := st.SaveHostInventory(ctx, protocol.HostInventory{
		AgentID:          "starfort-rogue-99",
		Hostname:         "edge.vauban.example.com",
		CollectedAt:      now,
		OS:               protocol.OSMetadata{Family: "linux", Architecture: "amd64"},
		ListeningSockets: nil,
	}); err != nil {
		t.Fatalf("SaveHostInventory rogue: %v", err)
	}

	// 3. Submit initial PerimeterAuditReport.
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
				ExpiresAt:       now.Add(6 * 24 * time.Hour),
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
			{
				Port:                9090,
				StatusCode:          200,
				HSTS:                protocol.HeaderCheck{Present: false},
				CSP:                 protocol.HeaderCheck{Present: false},
				XFrameOptions:       protocol.HeaderCheck{Present: false},
				XContentTypeOptions: protocol.HeaderCheck{Present: false},
				ServerBannerExposed: true,
				ServerBanner:        "internal-metrics/0.9",
			},
		},
	}
	submitAuthorizedReport(t, ctx, st, "sapper-vps-01", initialReport, now)

	// Also submit a report for an unmapped external target (no HostExposurePolicy) with reachable port 22:
	// Medium #7 requires unmapped reachable targets to still produce an UNEXPECTED_EXPOSURE finding!
	unmappedReport := protocol.PerimeterAuditReport{
		JobID:             "job-unmapped-001",
		AgentID:           "sapper-vps-01",
		TargetHost:        "orphan.vauban.example.com",
		OwnershipVerified: true,
		AuditedAt:         now,
		PortResults:       []protocol.PortReachability{{Port: 22, Reachable: true, LatencyMs: 9}},
	}
	submitAuthorizedReport(t, ctx, st, "sapper-vps-01", unmappedReport, now.Add(time.Second))

	openFindings, err := eng.CorrelateAll(ctx)
	if err != nil {
		t.Fatalf("CorrelateAll initial: %v", err)
	}

	byID := make(map[string]protocol.SecurityFinding, len(openFindings))
	for _, f := range openFindings {
		byID[f.FindingID] = f
	}

	if _, bad := byID["UNEXPECTED_EXPOSURE:edge.vauban.example.com:443"]; bad {
		t.Fatalf("port 443 is intended_public and must not be flagged")
	}
	if f, ok := byID["UNEXPECTED_EXPOSURE:edge.vauban.example.com:9090"]; !ok || f.AgentID != "starfort-edge-01" {
		t.Fatalf("expected port 9090 finding bound to starfort-edge-01 (not hijacked by rogue), got %+v", f)
	}
	if _, ok := byID["UNEXPECTED_EXPOSURE:orphan.vauban.example.com:22"]; !ok {
		t.Fatalf("expected UNEXPECTED_EXPOSURE for unmapped target orphan.vauban.example.com:22")
	}
	for _, rule := range []string{"tls_protocol", "tls_cert_expiry", "http_security_headers"} {
		if _, ok := byID["POSTURE_DRIFT:edge.vauban.example.com:443:"+rule]; !ok {
			t.Fatalf("missing expected posture drift finding %s", rule)
		}
	}

	// Medium #3 regression: remediating an internal-only host with NO HostExposurePolicy must NEVER
	// enqueue a sapper job leaking internal hostnames or internal/loopback ports!
	_, adminPriv, _ := crypto.GenerateEd25519KeyPair()
	internalOnlyTask := protocol.SignedRemediationTask{
		TaskID:        "task-internal-only",
		TargetAgentID: "starfort-rogue-99",
		Action:        protocol.ActionReloadService,
		Parameters: protocol.ActionParameters{
			ReloadService: &protocol.ReloadServiceParams{UnitName: "sshd.service"},
		},
		IssuedAt:  now,
		ExpiresAt: now.Add(10 * time.Minute),
	}
	_ = crypto.SignRemediationTask(adminPriv, &internalOnlyTask)
	leakedJobs, err := eng.OnRemediationCompleted(ctx, internalOnlyTask, protocol.RemediationTaskResult{
		TaskID:      internalOnlyTask.TaskID,
		AgentID:     "starfort-rogue-99",
		Status:      protocol.TaskStatusSucceeded,
		CompletedAt: now,
	})
	if err != nil || len(leakedJobs) != 0 {
		t.Fatalf("expected 0 sapper jobs for internal host without policy (prevent inventory leak), got %+v (err=%v)", leakedJobs, err)
	}

	// 4. Complete firewall remediation on starfort-edge-01 and verify auto-verification job NEVER includes loopback port 5432!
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
	_ = crypto.SignRemediationTask(adminPriv, &fwTask)

	verifyJobs, err := eng.OnRemediationCompleted(ctx, fwTask, protocol.RemediationTaskResult{
		TaskID:      fwTask.TaskID,
		AgentID:     "starfort-edge-01",
		Status:      protocol.TaskStatusSucceeded,
		CompletedAt: now.Add(time.Minute),
	})
	if err != nil || len(verifyJobs) != 1 {
		t.Fatalf("expected 1 verification job, got %+v (err=%v)", verifyJobs, err)
	}
	if slices.Contains(verifyJobs[0].Ports, 5432) {
		t.Fatalf("verification job leaked internal loopback port 5432 to external sapper: %v", verifyJobs[0].Ports)
	}

	// 5. Lease and submit the follow-up verification report resolving all edge findings.
	verifiedAt := now.Add(2 * time.Minute)
	eng = New(st, func() time.Time { return verifiedAt })
	claimedVerify, err := st.ClaimPerimeterJobs(ctx, "sapper-vps-01", 2, verifiedAt)
	if err != nil || len(claimedVerify) != 1 {
		t.Fatalf("expected to claim verification job, got %+v (err=%v)", claimedVerify, err)
	}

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
	if err := st.SavePerimeterReport(ctx, followupReport, verifiedAt); err != nil {
		t.Fatalf("SavePerimeterReport followup: %v", err)
	}

	remainingOpen, err := eng.CorrelateAll(ctx)
	if err != nil {
		t.Fatalf("CorrelateAll followup: %v", err)
	}
	// Only the unmapped orphan target finding should remain open; all 4 edge findings are resolved!
	if len(remainingOpen) != 1 || remainingOpen[0].TargetHost != "orphan.vauban.example.com" {
		t.Fatalf("expected only orphan target finding open, got %+v", remainingOpen)
	}
}

func TestPurpleTeamDeepCorrelationPartialReportsAndRollbackRemediation(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer st.Close()

	now := time.Date(2026, 12, 27, 21, 0, 0, 0, time.UTC)
	eng := New(st, func() time.Time { return now })

	if err := st.UpsertHostPolicy(ctx, protocol.HostExposurePolicy{
		AgentID:             "starfort-bastion-01",
		ExternalTargets:     []string{"bastion.vauban.example.com"},
		IntendedPublicPorts: []uint16{22, 80, 443},
		UpdatedAt:           now,
	}); err != nil {
		t.Fatalf("UpsertHostPolicy: %v", err)
	}

	// Internal inventory reports sshd with PermitRootLogin=yes and PasswordAuthentication=yes.
	inv := protocol.HostInventory{
		AgentID:     "starfort-bastion-01",
		Hostname:    "bastion01.internal.vauban.local",
		CollectedAt: now,
		OS:          protocol.OSMetadata{Family: "linux", Architecture: "amd64"},
		ListeningSockets: []protocol.ListeningSocket{
			{Protocol: protocol.ProtocolTCP, LocalAddress: "0.0.0.0", Port: 22, ProcessName: "sshd"},
			{Protocol: protocol.ProtocolTCP, LocalAddress: "0.0.0.0", Port: 80, ProcessName: "nginx"},
			{Protocol: protocol.ProtocolTCP, LocalAddress: "0.0.0.0", Port: 443, ProcessName: "nginx"},
		},
		Hardening: &protocol.HostHardeningPosture{
			FirewallActive:          true,
			FirewallBackendDetected: "nftables",
			SSHConfig: &protocol.SSHHardeningCheck{
				PermitRootLogin:        "yes",
				PasswordAuthentication: "yes",
			},
		},
	}
	if err := st.SaveHostInventory(ctx, inv); err != nil {
		t.Fatalf("SaveHostInventory: %v", err)
	}

	// 1. Submit initial report covering ports 22 and 443 triggering all 5 new correlation rules.
	rep1 := protocol.PerimeterAuditReport{
		JobID:             "job-purple-001",
		AgentID:           "sapper-vps-01",
		TargetHost:        "bastion.vauban.example.com",
		OwnershipVerified: true,
		AuditedAt:         now,
		PortResults: []protocol.PortReachability{
			{Port: 22, Reachable: true, LatencyMs: 8},
			{Port: 443, Reachable: true, LatencyMs: 10},
		},
		TLSFindings: []protocol.TLSCertificateMetadata{
			{
				Port:            443,
				ProtocolVersion: "TLS 1.3",
				Subject:         "CN=bastion.vauban.example.com",
				Issuer:          "CN=Vauban CA",
				NotBefore:       now.Add(-24 * time.Hour),
				ExpiresAt:       now.Add(60 * 24 * time.Hour),
				VerifiedChain:   true,
			},
		},
		HTTPFindings: []protocol.HTTPSecurityHeaderFindings{
			{
				Port:                    443,
				StatusCode:              200,
				HSTS:                    protocol.HeaderCheck{Present: true, Value: "max-age=31536000"},
				CSP:                     protocol.HeaderCheck{Present: true, Value: "default-src 'self'"},
				XFrameOptions:           protocol.HeaderCheck{Present: true, Value: "DENY"},
				XContentTypeOptions:     protocol.HeaderCheck{Present: true, Value: "nosniff"},
				CORSWildcardCredentials: true,
				InsecureCookies:         []string{"vauban_sid", "prefs_tok"},
				ExposedPaths: []protocol.ExposedPathFinding{
					{Path: "/.env", StatusCode: 200, Evidence: "APP_ENV=prod"},
					{Path: "/.git/HEAD", StatusCode: 200, Evidence: "ref: refs/heads/main"},
					{Path: "/metrics", StatusCode: 200, Evidence: "go_goroutines"},
				},
			},
		},
		SSHFindings: []protocol.SSHBannerMetadata{
			{Port: 22, Banner: "SSH-2.0-OpenSSH_9.6", ProtocolVersion: "2.0"},
		},
	}
	submitAuthorizedReport(t, ctx, st, "sapper-vps-01", rep1, now)

	delta1, err := eng.CorrelateReport(ctx, rep1)
	if err != nil {
		t.Fatalf("CorrelateReport rep1: %v", err)
	}
	if len(delta1.NewlyOpened) != 7 {
		t.Fatalf("expected 7 newly opened findings (3 paths + CORS + cookie + 2 SSH), got %d: %+v", len(delta1.NewlyOpened), delta1.NewlyOpened)
	}

	byID := make(map[string]protocol.SecurityFinding, len(delta1.OpenFindings))
	for _, f := range delta1.OpenFindings {
		byID[f.FindingID] = f
	}

	// Verify severities & categories for all 5 rules.
	if f := byID["UNEXPECTED_EXPOSURE:bastion.vauban.example.com:443:exposed_sensitive_path:/.env"]; f.Severity != protocol.SeverityCritical || f.Category != protocol.FindingUnexpectedExposure {
		t.Fatalf("expected CRITICAL UNEXPECTED_EXPOSURE for /.env, got %+v", f)
	}
	if f := byID["UNEXPECTED_EXPOSURE:bastion.vauban.example.com:443:exposed_sensitive_path:/.git/HEAD"]; f.Severity != protocol.SeverityCritical {
		t.Fatalf("expected CRITICAL for /.git/HEAD, got %+v", f)
	}
	if f := byID["UNEXPECTED_EXPOSURE:bastion.vauban.example.com:443:exposed_sensitive_path:/metrics"]; f.Severity != protocol.SeverityHigh {
		t.Fatalf("expected HIGH for /metrics, got %+v", f)
	}
	if f := byID["POSTURE_DRIFT:bastion.vauban.example.com:443:cors_misconfig"]; f.Severity != protocol.SeverityHigh {
		t.Fatalf("expected HIGH cors_misconfig, got %+v", f)
	}
	if f := byID["POSTURE_DRIFT:bastion.vauban.example.com:443:insecure_cookie"]; f.Severity != protocol.SeverityMedium {
		t.Fatalf("expected MEDIUM insecure_cookie, got %+v", f)
	}
	if f := byID["POSTURE_DRIFT:bastion.vauban.example.com:22:ssh_root_login_exposed"]; f.Severity != protocol.SeverityCritical {
		t.Fatalf("expected CRITICAL ssh_root_login_exposed, got %+v", f)
	}
	if f := byID["POSTURE_DRIFT:bastion.vauban.example.com:22:ssh_password_auth_exposed"]; f.Severity != protocol.SeverityHigh {
		t.Fatalf("expected HIGH ssh_password_auth_exposed, got %+v", f)
	}

	// 2. Partial report covering ONLY port 80 MUST NOT falsely resolve findings on ports 22 or 443!
	repPartial80 := protocol.PerimeterAuditReport{
		JobID:             "job-purple-002-partial80",
		AgentID:           "sapper-vps-01",
		TargetHost:        "bastion.vauban.example.com",
		OwnershipVerified: true,
		AuditedAt:         now.Add(10 * time.Second),
		PortResults:       []protocol.PortReachability{{Port: 80, Reachable: true, LatencyMs: 5}},
		HTTPFindings: []protocol.HTTPSecurityHeaderFindings{
			{
				Port:                80,
				StatusCode:          301,
				HSTS:                protocol.HeaderCheck{Present: true, Value: "max-age=31536000"},
				CSP:                 protocol.HeaderCheck{Present: true, Value: "default-src 'self'"},
				XFrameOptions:       protocol.HeaderCheck{Present: true, Value: "DENY"},
				XContentTypeOptions: protocol.HeaderCheck{Present: true, Value: "nosniff"},
			},
		},
	}
	submitAuthorizedReport(t, ctx, st, "sapper-vps-01", repPartial80, now.Add(10*time.Second))

	deltaPartial, err := eng.CorrelateReport(ctx, repPartial80)
	if err != nil {
		t.Fatalf("CorrelateReport partial 80: %v", err)
	}
	if len(deltaPartial.NewlyResolved) != 0 || len(deltaPartial.OpenFindings) != 7 {
		t.Fatalf("partial report on port 80 falsely resolved findings on 22/443: resolved=%+v open=%d", deltaPartial.NewlyResolved, len(deltaPartial.OpenFindings))
	}

	// 3. Harden sshd in HostInventory and submit clean report for 22 and 443 -> all 7 findings resolve!
	inv.Hardening.SSHConfig.PermitRootLogin = "no"
	inv.Hardening.SSHConfig.PasswordAuthentication = "no"
	inv.CollectedAt = now.Add(20 * time.Second)
	if err := st.SaveHostInventory(ctx, inv); err != nil {
		t.Fatalf("SaveHostInventory hardened: %v", err)
	}

	repClean := protocol.PerimeterAuditReport{
		JobID:             "job-purple-003-clean",
		AgentID:           "sapper-vps-01",
		TargetHost:        "bastion.vauban.example.com",
		OwnershipVerified: true,
		AuditedAt:         now.Add(30 * time.Second),
		PortResults: []protocol.PortReachability{
			{Port: 22, Reachable: true, LatencyMs: 8},
			{Port: 443, Reachable: true, LatencyMs: 9},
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
		SSHFindings: []protocol.SSHBannerMetadata{
			{Port: 22, Banner: "SSH-2.0-OpenSSH_9.6", ProtocolVersion: "2.0"},
		},
	}
	submitAuthorizedReport(t, ctx, st, "sapper-vps-01", repClean, now.Add(30*time.Second))

	deltaClean, err := eng.CorrelateReport(ctx, repClean)
	if err != nil {
		t.Fatalf("CorrelateReport clean: %v", err)
	}
	if len(deltaClean.NewlyResolved) != 7 || len(deltaClean.OpenFindings) != 0 {
		t.Fatalf("expected all 7 findings resolved, got newlyResolved=%d open=%+v", len(deltaClean.NewlyResolved), deltaClean.OpenFindings)
	}

	// 4. Test OnRemediationCompleted for ACTION_REVOKE_FIREWALL_RULE and ACTION_MANAGE_SERVICE.
	_, adminPriv, _ := crypto.GenerateEd25519KeyPair()
	revokeTask := protocol.SignedRemediationTask{
		TaskID:        "task-revoke-9090",
		TargetAgentID: "starfort-bastion-01",
		Action:        protocol.ActionRevokeFirewallRule,
		Parameters: protocol.ActionParameters{
			RevokeFirewallRule: &protocol.ApplyFirewallRuleParams{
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
	_ = crypto.SignRemediationTask(adminPriv, &revokeTask)
	revokeJobs, err := eng.OnRemediationCompleted(ctx, revokeTask, protocol.RemediationTaskResult{
		TaskID:      revokeTask.TaskID,
		AgentID:     "starfort-bastion-01",
		Status:      protocol.TaskStatusSucceeded,
		CompletedAt: now.Add(40 * time.Second),
	})
	if err != nil || len(revokeJobs) != 1 || !slices.Contains(revokeJobs[0].Ports, 9090) {
		t.Fatalf("expected verification job probing revoked firewall port 9090, got %+v (err=%v)", revokeJobs, err)
	}
	if !revokeJobs[0].CheckHTTPPaths || !revokeJobs[0].CheckSSH {
		t.Fatalf("expected verification job to enable CheckHTTPPaths & CheckSSH, got %+v", revokeJobs[0])
	}

	stopTask := protocol.SignedRemediationTask{
		TaskID:        "task-stop-svc",
		TargetAgentID: "starfort-bastion-01",
		Action:        protocol.ActionManageService,
		Parameters: protocol.ActionParameters{
			ManageService: &protocol.ManageServiceParams{
				UnitName:  "metrics-exporter.service",
				Operation: protocol.ServiceOpStop,
			},
		},
		IssuedAt:  now,
		ExpiresAt: now.Add(10 * time.Minute),
	}
	_ = crypto.SignRemediationTask(adminPriv, &stopTask)
	stopJobs, err := eng.OnRemediationCompleted(ctx, stopTask, protocol.RemediationTaskResult{
		TaskID:      stopTask.TaskID,
		AgentID:     "starfort-bastion-01",
		Status:      protocol.TaskStatusSucceeded,
		CompletedAt: now.Add(45 * time.Second),
	})
	if err != nil || len(stopJobs) != 1 {
		t.Fatalf("expected 1 verification job on ACTION_MANAGE_SERVICE stop, got %+v (err=%v)", stopJobs, err)
	}
}
