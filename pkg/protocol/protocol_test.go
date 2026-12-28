package protocol

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestHostInventoryValidate(t *testing.T) {
	now := time.Date(2026, 12, 22, 13, 0, 0, 0, time.UTC)

	validInventory := func() HostInventory {
		return HostInventory{
			AgentID:     "starfort-db-01",
			Hostname:    "db01.internal.vauban.local",
			CollectedAt: now,
			OS: OSMetadata{
				Family:        "linux",
				Distribution:  "debian",
				Version:       "12.8",
				KernelVersion: "6.1.0-28-amd64",
				Architecture:  "amd64",
			},
			ListeningSockets: []ListeningSocket{
				{
					Protocol:     ProtocolTCP,
					LocalAddress: "127.0.0.1",
					Port:         5432,
					ProcessName:  "postgres",
					PID:          1142,
				},
				{
					Protocol:     ProtocolUDP,
					LocalAddress: "::1",
					Port:         323,
					ProcessName:  "chronyd",
					PID:          612,
				},
			},
			SystemdUnits: []SystemdUnit{
				{
					Name:        "postgresql.service",
					LoadState:   "loaded",
					ActiveState: "active",
					SubState:    "running",
				},
			},
			Containers: []ContainerSummary{
				{
					ID:      "9c2d8f4a1b3e",
					Name:    "pgbouncer",
					Image:   "edoburu/pgbouncer:v1.23.1",
					Runtime: "containerd",
					State:   "running",
				},
			},
			Packages: []InstalledPackage{
				{
					Name:         "openssh-server",
					Version:      "1:9.2p1-2+deb12u3",
					Architecture: "amd64",
					Manager:      "dpkg",
				},
			},
			Remediation: &HostRemediationCapabilities{
				ReadOnly:             true,
				AllowedServices:      []string{"postgresql.service"},
				AllowedPackages:      []string{"openssh-server"},
				AllowedFirewallPorts: []uint16{5432},
				FirewallBackend:      "iptables",
				PackageManager:       "apt",
			},
			Hardening: &HostHardeningPosture{
				SSHConfig: &SSHHardeningCheck{
					PermitRootLogin:        "no",
					PasswordAuthentication: "no",
				},
				PendingSecurityUpdates:  2,
				FirewallActive:          true,
				FirewallBackendDetected: "iptables",
				UnexpectedSUIDCount:     0,
			},
		}
	}

	tests := []struct {
		name    string
		mutate  func(*HostInventory)
		wantErr error
	}{
		{
			name:    "valid full host inventory",
			mutate:  func(*HostInventory) {},
			wantErr: nil,
		},
		{
			name: "shell metacharacter in agent_id",
			mutate: func(inv *HostInventory) {
				inv.AgentID = "starfort;id"
			},
			wantErr: ErrShellMetacharDetected,
		},
		{
			name: "invalid hostname",
			mutate: func(inv *HostInventory) {
				inv.Hostname = "-bad..hostname-"
			},
			wantErr: ErrInvalidHostname,
		},
		{
			name: "missing collected_at timestamp",
			mutate: func(inv *HostInventory) {
				inv.CollectedAt = time.Time{}
			},
			wantErr: ErrInvalidTimestamp,
		},
		{
			name: "unsupported socket protocol",
			mutate: func(inv *HostInventory) {
				inv.ListeningSockets[0].Protocol = "sctp"
			},
			wantErr: ErrInvalidProtocol,
		},
		{
			name: "invalid local IP address",
			mutate: func(inv *HostInventory) {
				inv.ListeningSockets[0].LocalAddress = "999.999.0.1"
			},
			wantErr: ErrInvalidAddress,
		},
		{
			name: "zero listening port",
			mutate: func(inv *HostInventory) {
				inv.ListeningSockets[0].Port = 0
			},
			wantErr: ErrInvalidPort,
		},
		{
			name: "zero remediation allowed_firewall_ports entry",
			mutate: func(inv *HostInventory) {
				inv.Remediation.AllowedFirewallPorts = []uint16{5432, 0}
			},
			wantErr: ErrInvalidPort,
		},
		{
			name: "shell metacharacter in remediation allowed_services",
			mutate: func(inv *HostInventory) {
				inv.Remediation.AllowedServices = []string{"nginx.service;id"}
			},
			wantErr: ErrShellMetacharDetected,
		},
		{
			name: "shell metacharacter in remediation allowed_packages",
			mutate: func(inv *HostInventory) {
				inv.Remediation.AllowedPackages = []string{"openssl$(whoami)"}
			},
			wantErr: ErrShellMetacharDetected,
		},
		{
			name: "shell metacharacter in remediation firewall_backend",
			mutate: func(inv *HostInventory) {
				inv.Remediation.FirewallBackend = "iptables|sh"
			},
			wantErr: ErrShellMetacharDetected,
		},
		{
			name: "shell metacharacter in remediation package_manager",
			mutate: func(inv *HostInventory) {
				inv.Remediation.PackageManager = "apt && id"
			},
			wantErr: ErrShellMetacharDetected,
		},
		{
			name: "shell metacharacter in hardening ssh permit_root_login",
			mutate: func(inv *HostInventory) {
				inv.Hardening.SSHConfig.PermitRootLogin = "no;id"
			},
			wantErr: ErrShellMetacharDetected,
		},
		{
			name: "shell metacharacter in hardening firewall_backend_detected",
			mutate: func(inv *HostInventory) {
				inv.Hardening.FirewallBackendDetected = "nft|sh"
			},
			wantErr: ErrShellMetacharDetected,
		},
		{
			name: "negative hardening pending_security_updates",
			mutate: func(inv *HostInventory) {
				inv.Hardening.PendingSecurityUpdates = -1
			},
			wantErr: errors.New("negative"),
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			inv := validInventory()
			tc.mutate(&inv)
			err := inv.Validate()
			if tc.wantErr == nil {
				if err != nil {
					t.Fatalf("Validate() unexpected error: %v", err)
				}
				raw, mErr := json.Marshal(inv)
				if mErr != nil {
					t.Fatalf("json.Marshal failed: %v", mErr)
				}
				var decoded HostInventory
				if uErr := json.Unmarshal(raw, &decoded); uErr != nil {
					t.Fatalf("json.Unmarshal failed: %v", uErr)
				}
				if err := decoded.Validate(); err != nil {
					t.Fatalf("round-tripped HostInventory failed Validate(): %v", err)
				}
				return
			}
			if err == nil || (!errors.Is(err, tc.wantErr) && !strings.Contains(err.Error(), tc.wantErr.Error())) {
				t.Fatalf("Validate() error = %v, want errors.Is(_, %v)", err, tc.wantErr)
			}
		})
	}
}

func TestPerimeterAuditModelsValidate(t *testing.T) {
	now := time.Date(2026, 12, 22, 13, 15, 0, 0, time.UTC)

	jobTests := []struct {
		name    string
		job     PerimeterAuditJob
		wantErr error
	}{
		{
			name: "valid domain audit job",
			job: PerimeterAuditJob{
				JobID:            "job-20261222-001",
				TargetHost:       "edge.vauban.example.com",
				Ports:            []uint16{80, 443, 8443},
				CheckTLS:         true,
				CheckHTTPHeaders: true,
				CheckHTTPPaths:   true,
				CheckSSH:         true,
				CreatedAt:        now,
			},
			wantErr: nil,
		},
		{
			name: "valid IPv4 target audit job",
			job: PerimeterAuditJob{
				JobID:      "job-20261222-002",
				TargetHost: "203.0.113.10",
				Ports:      []uint16{443},
				CheckTLS:   true,
				CreatedAt:  now,
			},
			wantErr: nil,
		},
		{
			name: "rejects URL scheme in target_host",
			job: PerimeterAuditJob{
				JobID:      "job-20261222-003",
				TargetHost: "https://edge.vauban.example.com/admin",
				Ports:      []uint16{443},
				CreatedAt:  now,
			},
			wantErr: ErrInvalidHostname,
		},
		{
			name: "rejects shell metacharacters in target_host",
			job: PerimeterAuditJob{
				JobID:      "job-20261222-004",
				TargetHost: "edge.example.com;curl evil.tld",
				Ports:      []uint16{443},
				CreatedAt:  now,
			},
			wantErr: ErrShellMetacharDetected,
		},
		{
			name: "rejects empty port slice",
			job: PerimeterAuditJob{
				JobID:      "job-20261222-005",
				TargetHost: "edge.example.com",
				Ports:      nil,
				CreatedAt:  now,
			},
			wantErr: ErrInvalidPort,
		},
		{
			name: "rejects duplicate ports",
			job: PerimeterAuditJob{
				JobID:      "job-20261222-006",
				TargetHost: "edge.example.com",
				Ports:      []uint16{443, 443},
				CreatedAt:  now,
			},
			wantErr: ErrInvalidPort,
		},
		{
			name: "rejects excessive port list (> MaxPortsPerAuditJob)",
			job: func() PerimeterAuditJob {
				ports := make([]uint16, MaxPortsPerAuditJob+1)
				for i := range ports {
					ports[i] = uint16(i + 1)
				}
				return PerimeterAuditJob{
					JobID:      "job-20261222-007",
					TargetHost: "edge.example.com",
					Ports:      ports,
					CreatedAt:  now,
				}
			}(),
			wantErr: ErrInvalidPort,
		},
	}

	for _, tc := range jobTests {
		t.Run("job/"+tc.name, func(t *testing.T) {
			err := tc.job.Validate()
			if tc.wantErr == nil {
				if err != nil {
					t.Fatalf("PerimeterAuditJob.Validate() unexpected error: %v", err)
				}
				return
			}
			if err == nil || !errors.Is(err, tc.wantErr) {
				t.Fatalf("PerimeterAuditJob.Validate() error = %v, want %v", err, tc.wantErr)
			}
		})
	}

	validReport := PerimeterAuditReport{
		JobID:             "job-20261222-001",
		AgentID:           "sapper-eu-west-01",
		TargetHost:        "edge.vauban.example.com",
		OwnershipVerified: true,
		AuditedAt:         now,
		PortResults: []PortReachability{
			{Port: 80, Reachable: true, LatencyMs: 14},
			{Port: 443, Reachable: true, LatencyMs: 15},
			{Port: 8443, Reachable: false, Error: "connect: connection timed out"},
		},
		TLSFindings: []TLSCertificateMetadata{
			{
				Port:            443,
				ProtocolVersion: "TLS 1.3",
				CipherSuite:     "TLS_AES_128_GCM_SHA256",
				Subject:         "CN=edge.vauban.example.com",
				Issuer:          "CN=Let's Encrypt E6,O=Let's Encrypt,C=US",
				SANs:            []string{"edge.vauban.example.com"},
				NotBefore:       now.Add(-24 * time.Hour),
				ExpiresAt:       now.Add(60 * 24 * time.Hour),
				Expired:         false,
				VerifiedChain:   true,
			},
		},
		HTTPFindings: []HTTPSecurityHeaderFindings{
			{
				Port:                    443,
				StatusCode:              200,
				HSTS:                    HeaderCheck{Present: true, Value: "max-age=63072000; includeSubDomains"},
				CSP:                     HeaderCheck{Present: true, Value: "default-src 'self'"},
				XFrameOptions:           HeaderCheck{Present: true, Value: "DENY"},
				XContentTypeOptions:     HeaderCheck{Present: true, Value: "nosniff"},
				ReferrerPolicy:          HeaderCheck{Present: true, Value: "no-referrer"},
				ServerBannerExposed:     true,
				ServerBanner:            "nginx/1.26.2",
				CORSWildcardCredentials: true,
				InsecureCookies:         []string{"sessionid"},
				ExposedPaths: []ExposedPathFinding{
					{Path: "/metrics", StatusCode: 200, Evidence: "# HELP process_cpu_seconds_total"},
				},
			},
		},
		SSHFindings: []SSHBannerMetadata{
			{
				Port:            22,
				Banner:          "SSH-2.0-OpenSSH_10.0p2 Debian-7",
				ProtocolVersion: "2.0",
			},
		},
	}

	if err := validReport.Validate(); err != nil {
		t.Fatalf("valid PerimeterAuditReport failed Validate(): %v", err)
	}

	badPathReport := validReport
	badPathReport.HTTPFindings = []HTTPSecurityHeaderFindings{
		{
			Port:         443,
			StatusCode:   200,
			ExposedPaths: []ExposedPathFinding{{Path: "metrics", StatusCode: 200}},
		},
	}
	if err := badPathReport.Validate(); err == nil {
		t.Fatalf("expected error for exposed path missing leading slash")
	}

	badSSHReport := validReport
	badSSHReport.SSHFindings = []SSHBannerMetadata{{Port: 22, Banner: ""}}
	if err := badSSHReport.Validate(); err == nil {
		t.Fatalf("expected error for empty SSH banner")
	}

	badReport := validReport
	badReport.HTTPFindings = []HTTPSecurityHeaderFindings{
		{
			Port:                443,
			StatusCode:          200,
			ServerBannerExposed: true,
			ServerBanner:        "",
		},
	}
	if err := badReport.Validate(); err == nil {
		t.Fatalf("expected error when ServerBannerExposed is true without ServerBanner")
	}
}

func TestSignedRemediationTaskValidation(t *testing.T) {
	now := time.Date(2026, 12, 22, 13, 30, 0, 0, time.UTC)
	dummySig := base64.StdEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))

	baseTask := func(action ActionType, params ActionParameters) SignedRemediationTask {
		return SignedRemediationTask{
			TaskID:        "task-rem-20261222-01",
			TargetAgentID: "starfort-web-01",
			Nonce:         "0123456789abcdef0123456789abcdef",
			Action:        action,
			Parameters:    params,
			IssuedAt:      now,
			ExpiresAt:     now.Add(15 * time.Minute),
			Signature:     dummySig,
		}
	}

	tests := []struct {
		name    string
		task    SignedRemediationTask
		wantErr error
	}{
		{
			name: "valid ACTION_RELOAD_SERVICE",
			task: baseTask(ActionReloadService, ActionParameters{
				ReloadService: &ReloadServiceParams{UnitName: "nginx.service"},
			}),
			wantErr: nil,
		},
		{
			name: "valid ACTION_UPDATE_PACKAGE with epoch and tilde",
			task: baseTask(ActionUpdatePackage, ActionParameters{
				UpdatePackage: &UpdatePackageParams{
					PackageName:   "openssh-server",
					TargetVersion: "1:9.2p1-2+deb12u3~bpo1",
				},
			}),
			wantErr: nil,
		},
		{
			name: "valid ACTION_APPLY_FIREWALL_RULE IPv4",
			task: baseTask(ActionApplyFirewallRule, ActionParameters{
				ApplyFirewallRule: &ApplyFirewallRuleParams{
					Direction:  FirewallDirectionInbound,
					Decision:   FirewallDecisionDeny,
					Protocol:   ProtocolTCP,
					SourceCIDR: "198.51.100.0/24",
					Port:       22,
				},
			}),
			wantErr: nil,
		},
		{
			name: "valid ACTION_APPLY_FIREWALL_RULE IPv6",
			task: baseTask(ActionApplyFirewallRule, ActionParameters{
				ApplyFirewallRule: &ApplyFirewallRuleParams{
					Direction:  FirewallDirectionInbound,
					Decision:   FirewallDecisionAllow,
					Protocol:   ProtocolUDP,
					SourceCIDR: "2001:db8:abcd::/48",
					Port:       51820,
				},
			}),
			wantErr: nil,
		},
		{
			name: "valid ACTION_REVOKE_FIREWALL_RULE IPv4",
			task: baseTask(ActionRevokeFirewallRule, ActionParameters{
				RevokeFirewallRule: &ApplyFirewallRuleParams{
					Direction:  FirewallDirectionInbound,
					Decision:   FirewallDecisionDeny,
					Protocol:   ProtocolTCP,
					SourceCIDR: "0.0.0.0/0",
					Port:       9090,
				},
			}),
			wantErr: nil,
		},
		{
			name: "valid ACTION_MANAGE_SERVICE restart",
			task: baseTask(ActionManageService, ActionParameters{
				ManageService: &ManageServiceParams{
					UnitName:  "vauban-demo-app.service",
					Operation: ServiceOpRestart,
				},
			}),
			wantErr: nil,
		},
		{
			name: "rejects invalid ACTION_MANAGE_SERVICE operation",
			task: baseTask(ActionManageService, ActionParameters{
				ManageService: &ManageServiceParams{
					UnitName:  "nginx.service",
					Operation: ServiceOperation("enable"),
				},
			}),
			wantErr: ErrInvalidActionParams,
		},
		{
			name: "rejects shell metacharacter in ACTION_MANAGE_SERVICE unit_name",
			task: baseTask(ActionManageService, ActionParameters{
				ManageService: &ManageServiceParams{
					UnitName:  "nginx.service;id",
					Operation: ServiceOpStop,
				},
			}),
			wantErr: ErrShellMetacharDetected,
		},
		{
			name: "rejects mismatched revoke_firewall_rule for apply action",
			task: baseTask(ActionApplyFirewallRule, ActionParameters{
				RevokeFirewallRule: &ApplyFirewallRuleParams{
					Direction:  FirewallDirectionInbound,
					Decision:   FirewallDecisionDeny,
					Protocol:   ProtocolTCP,
					SourceCIDR: "0.0.0.0/0",
					Port:       9090,
				},
			}),
			wantErr: ErrInvalidActionParams,
		},
		{
			name: "rejects unknown uncompiled ActionType",
			task: baseTask(ActionType("ACTION_EXEC_SHELL"), ActionParameters{
				ReloadService: &ReloadServiceParams{UnitName: "nginx.service"},
			}),
			wantErr: ErrInvalidActionType,
		},
		{
			name: "rejects shell command chaining in unit_name",
			task: baseTask(ActionReloadService, ActionParameters{
				ReloadService: &ReloadServiceParams{UnitName: "nginx.service;cat /etc/shadow"},
			}),
			wantErr: ErrShellMetacharDetected,
		},
		{
			name: "rejects command substitution in package_name",
			task: baseTask(ActionUpdatePackage, ActionParameters{
				UpdatePackage: &UpdatePackageParams{
					PackageName:   "$(curl_attacker)",
					TargetVersion: "1.0.0",
				},
			}),
			wantErr: ErrShellMetacharDetected,
		},
		{
			name: "rejects newline control char in target_version",
			task: baseTask(ActionUpdatePackage, ActionParameters{
				UpdatePackage: &UpdatePackageParams{
					PackageName:   "curl",
					TargetVersion: "8.5.0\nid",
				},
			}),
			wantErr: ErrShellMetacharDetected,
		},
		{
			name: "rejects CLI option flag injection with leading hyphen in package_name",
			task: baseTask(ActionUpdatePackage, ActionParameters{
				UpdatePackage: &UpdatePackageParams{
					PackageName:   "--pre-invoke=sh",
					TargetVersion: "1.0.0",
				},
			}),
			wantErr: ErrInvalidActionParams,
		},
		{
			name: "rejects leading tilde expansion attempt in target_version",
			task: baseTask(ActionUpdatePackage, ActionParameters{
				UpdatePackage: &UpdatePackageParams{
					PackageName:   "openssl",
					TargetVersion: "~root",
				},
			}),
			wantErr: ErrInvalidActionParams,
		},
		{
			name: "rejects trailing apt remove modifier '-' on package_name",
			task: baseTask(ActionUpdatePackage, ActionParameters{
				UpdatePackage: &UpdatePackageParams{
					PackageName:   "openssl-",
					TargetVersion: "3.0.15",
				},
			}),
			wantErr: ErrInvalidActionParams,
		},
		{
			name: "rejects trailing apt install modifier '+' on target_version",
			task: baseTask(ActionUpdatePackage, ActionParameters{
				UpdatePackage: &UpdatePackageParams{
					PackageName:   "openssl",
					TargetVersion: "3.0.15+",
				},
			}),
			wantErr: ErrInvalidActionParams,
		},
		{
			name: "rejects non-digit leading target_version (dnf subpackage ambiguity)",
			task: baseTask(ActionUpdatePackage, ActionParameters{
				UpdatePackage: &UpdatePackageParams{
					PackageName:   "openssl",
					TargetVersion: "libs-3.0",
				},
			}),
			wantErr: ErrInvalidActionParams,
		},
		{
			name: "rejects unit_name without systemd unit extension",
			task: baseTask(ActionReloadService, ActionParameters{
				ReloadService: &ReloadServiceParams{UnitName: "../../bin/sh"},
			}),
			wantErr: ErrInvalidActionParams,
		},
		{
			name: "rejects non-canonical CIDR with host bits set",
			task: baseTask(ActionApplyFirewallRule, ActionParameters{
				ApplyFirewallRule: &ApplyFirewallRuleParams{
					Direction:  FirewallDirectionInbound,
					Decision:   FirewallDecisionDeny,
					Protocol:   ProtocolTCP,
					SourceCIDR: "198.51.100.42/24",
					Port:       22,
				},
			}),
			wantErr: ErrInvalidCIDR,
		},
		{
			name: "rejects mismatched parameter struct for action type",
			task: baseTask(ActionReloadService, ActionParameters{
				ReloadService: &ReloadServiceParams{UnitName: "nginx.service"},
				UpdatePackage: &UpdatePackageParams{PackageName: "curl", TargetVersion: "8.5.0"},
			}),
			wantErr: ErrInvalidActionParams,
		},
		{
			name: "rejects expires_at not strictly after issued_at",
			task: func() SignedRemediationTask {
				tk := baseTask(ActionReloadService, ActionParameters{
					ReloadService: &ReloadServiceParams{UnitName: "nginx.service"},
				})
				tk.ExpiresAt = tk.IssuedAt
				return tk
			}(),
			wantErr: ErrInvalidTimestamp,
		},
		{
			name: "rejects short replay nonce",
			task: func() SignedRemediationTask {
				tk := baseTask(ActionReloadService, ActionParameters{
					ReloadService: &ReloadServiceParams{UnitName: "nginx.service"},
				})
				tk.Nonce = "shortnonce"
				return tk
			}(),
			wantErr: ErrInvalidNonce,
		},
		{
			name: "rejects malformed signature length",
			task: func() SignedRemediationTask {
				tk := baseTask(ActionReloadService, ActionParameters{
					ReloadService: &ReloadServiceParams{UnitName: "nginx.service"},
				})
				tk.Signature = base64.StdEncoding.EncodeToString([]byte(strings.Repeat("x", 32)))
				return tk
			}(),
			wantErr: ErrInvalidSignatureFormat,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.task.Validate()
			if tc.wantErr == nil {
				if err != nil {
					t.Fatalf("SignedRemediationTask.Validate() unexpected error: %v", err)
				}
				return
			}
			if err == nil || !errors.Is(err, tc.wantErr) {
				t.Fatalf("SignedRemediationTask.Validate() error = %v, want errors.Is(_, %v)", err, tc.wantErr)
			}
		})
	}
}

func TestControlModeAndDispatchRemediationRequestValidate(t *testing.T) {
	if !ControlModeOffline.IsValid() || !ControlModeActive.IsValid() {
		t.Fatalf("expected offline and active ControlMode values to be valid")
	}
	if ControlMode("").IsValid() || ControlMode("push").IsValid() {
		t.Fatalf("expected empty or unknown ControlMode to be invalid")
	}

	validParams := ActionParameters{
		ReloadService: &ReloadServiceParams{UnitName: "nginx.service"},
	}

	tests := []struct {
		name    string
		req     DispatchRemediationRequest
		wantErr error
	}{
		{
			name: "valid default TTL (0)",
			req: DispatchRemediationRequest{
				TargetAgentID: "starfort-web-01",
				Action:        ActionReloadService,
				Parameters:    validParams,
			},
			wantErr: nil,
		},
		{
			name: "valid min TTL (60s)",
			req: DispatchRemediationRequest{
				TargetAgentID: "starfort-web-01",
				Action:        ActionReloadService,
				Parameters:    validParams,
				TTLSeconds:    60,
			},
			wantErr: nil,
		},
		{
			name: "valid max TTL (900s)",
			req: DispatchRemediationRequest{
				TargetAgentID: "starfort-web-01",
				Action:        ActionReloadService,
				Parameters:    validParams,
				TTLSeconds:    900,
			},
			wantErr: nil,
		},
		{
			name: "rejects invalid target_agent_id",
			req: DispatchRemediationRequest{
				TargetAgentID: "starfort;rm",
				Action:        ActionReloadService,
				Parameters:    validParams,
			},
			wantErr: ErrShellMetacharDetected,
		},
		{
			name: "rejects invalid action",
			req: DispatchRemediationRequest{
				TargetAgentID: "starfort-web-01",
				Action:        ActionType("ACTION_SHELL"),
				Parameters:    validParams,
			},
			wantErr: ErrInvalidActionType,
		},
		{
			name: "rejects mismatched parameters",
			req: DispatchRemediationRequest{
				TargetAgentID: "starfort-web-01",
				Action:        ActionUpdatePackage,
				Parameters:    validParams,
			},
			wantErr: ErrInvalidActionParams,
		},
		{
			name: "rejects TTL < 60s",
			req: DispatchRemediationRequest{
				TargetAgentID: "starfort-web-01",
				Action:        ActionReloadService,
				Parameters:    validParams,
				TTLSeconds:    59,
			},
			wantErr: ErrInvalidTimestamp,
		},
		{
			name: "rejects negative TTL",
			req: DispatchRemediationRequest{
				TargetAgentID: "starfort-web-01",
				Action:        ActionReloadService,
				Parameters:    validParams,
				TTLSeconds:    -10,
			},
			wantErr: ErrInvalidTimestamp,
		},
		{
			name: "rejects TTL > 900s",
			req: DispatchRemediationRequest{
				TargetAgentID: "starfort-web-01",
				Action:        ActionReloadService,
				Parameters:    validParams,
				TTLSeconds:    901,
			},
			wantErr: ErrInvalidTimestamp,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.req.Validate()
			if tc.wantErr == nil {
				if err != nil {
					t.Fatalf("DispatchRemediationRequest.Validate() unexpected error: %v", err)
				}
				return
			}
			if err == nil || !errors.Is(err, tc.wantErr) {
				t.Fatalf("DispatchRemediationRequest.Validate() error = %v, want errors.Is(_, %v)", err, tc.wantErr)
			}
		})
	}
}

func TestPurpleTeamControlModelsValidate(t *testing.T) {
	now := time.Date(2026, 12, 27, 21, 0, 0, 0, time.UTC)

	sched := AuditSchedule{
		ScheduleID:       "sched-01",
		TargetHost:       "edge.vauban.example.com",
		Ports:            []uint16{22, 80, 443},
		IntervalSeconds:  300,
		CheckTLS:         true,
		CheckHTTPHeaders: true,
		CheckHTTPPaths:   true,
		CheckSSH:         true,
		Enabled:          true,
		CreatedAt:        now,
	}
	if err := sched.Validate(); err != nil {
		t.Fatalf("valid AuditSchedule failed Validate(): %v", err)
	}
	badSched := sched
	badSched.IntervalSeconds = 30
	if err := badSched.Validate(); !errors.Is(err, ErrInvalidTimestamp) {
		t.Fatalf("expected ErrInvalidTimestamp for short interval, got %v", err)
	}
	badSched = sched
	badSched.IntervalSeconds = 90000
	if err := badSched.Validate(); !errors.Is(err, ErrInvalidTimestamp) {
		t.Fatalf("expected ErrInvalidTimestamp for >86400s interval, got %v", err)
	}

	wh := AlertWebhook{
		WebhookID: "wh-01",
		Name:      "Ops Discord",
		URL:       "https://hooks.example.com/vauban",
		Events:    []string{WebhookEventFindingOpened, WebhookEventCampaignCompleted},
		Enabled:   true,
		CreatedAt: now,
	}
	if err := wh.Validate(); err != nil {
		t.Fatalf("valid AlertWebhook failed Validate(): %v", err)
	}
	badWH := wh
	badWH.URL = "ftp://hooks.example.com/vauban"
	if err := badWH.Validate(); err == nil {
		t.Fatalf("expected error for non-http(s) webhook url")
	}
	badWH = wh
	badWH.Events = []string{"unknown_event"}
	if err := badWH.Validate(); err == nil {
		t.Fatalf("expected error for invalid webhook event")
	}
	badWH = wh
	badWH.Events = []string{WebhookEventFindingOpened, WebhookEventFindingOpened}
	if err := badWH.Validate(); err == nil {
		t.Fatalf("expected error for duplicate webhook event")
	}

	for _, tmpl := range []CampaignTemplate{
		CampaignPerimeterExposureDrill,
		CampaignTLSHardening,
		CampaignSSHBastionAudit,
		CampaignFullPurpleBaseline,
	} {
		if !tmpl.IsValid() {
			t.Fatalf("expected template %q to be valid", tmpl)
		}
	}
	if CampaignTemplate("bogus").IsValid() {
		t.Fatalf("expected bogus campaign template to be invalid")
	}

	dynSched := AuditSchedule{
		ScheduleID:        "sched-dyn-01",
		AgentID:           "starfort-web-01",
		SyncFromInventory: true,
		TargetHost:        "edge.vauban.example.com",
		Ports:             nil,
		IntervalSeconds:   300,
		Enabled:           true,
		CreatedAt:         now,
	}
	if err := dynSched.Validate(); err != nil {
		t.Fatalf("valid dynamic AuditSchedule failed Validate(): %v", err)
	}
	badDyn := dynSched
	badDyn.AgentID = ""
	if err := badDyn.Validate(); !errors.Is(err, ErrInvalidIdentifier) {
		t.Fatalf("expected ErrInvalidIdentifier when sync_from_inventory lacks agent_id, got %v", err)
	}
	badStatic := dynSched
	badStatic.SyncFromInventory = false
	if err := badStatic.Validate(); !errors.Is(err, ErrInvalidPort) {
		t.Fatalf("expected ErrInvalidPort when static schedule has empty ports, got %v", err)
	}
}

func TestKubernetesAndEnrollmentModelsValidate(t *testing.T) {
	now := time.Date(2026, 12, 28, 2, 0, 0, 0, time.UTC)

	inv := HostInventory{
		AgentID:     "k8s-prod-node-01",
		Hostname:    "node-01.k8s.internal",
		CollectedAt: now,
		OS:          OSMetadata{Family: "linux", Architecture: "amd64"},
		Remediation: &HostRemediationCapabilities{
			ReadOnly:             false,
			AllowedK8sNamespaces: []string{"apps", "ingress-nginx"},
		},
		Kubernetes: &KubernetesPosture{
			ClusterName: "prod-eu",
			NodeName:    "node-01",
			K8sVersion:  "v1.31.2",
			Pods: []K8sPodSummary{
				{Namespace: "apps", Name: "api-7f9d", Privileged: true, RunAsRoot: true},
			},
			Services: []K8sServiceExposure{
				{Namespace: "apps", Name: "api", Type: "NodePort", NodePorts: []uint16{30080}},
			},
			Ingresses: []K8sIngressExposure{
				{Namespace: "apps", Name: "api-ing", Hosts: []string{"api.example.com"}, HasTLS: false},
			},
		},
	}
	if err := inv.Validate(); err != nil {
		t.Fatalf("valid K8s HostInventory failed Validate(): %v", err)
	}
	badInv := inv
	badInv.Remediation = &HostRemediationCapabilities{AllowedK8sNamespaces: []string{"BAD_NS"}}
	if err := badInv.Validate(); err == nil {
		t.Fatalf("expected error for invalid k8s namespace")
	}

	dummySig := base64.StdEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))
	k8sTasks := []SignedRemediationTask{
		{
			TaskID: "task-k8s-1", TargetAgentID: "k8s-prod-node-01",
			Nonce: "0123456789abcdef0123456789abcdef", Action: ActionK8sRolloutRestart,
			Parameters: ActionParameters{K8sRolloutRestart: &K8sRolloutRestartParams{Namespace: "apps", Kind: K8sKindDeployment, Name: "api"}},
			IssuedAt:   now, ExpiresAt: now.Add(5 * time.Minute), Signature: dummySig,
		},
		{
			TaskID: "task-k8s-2", TargetAgentID: "k8s-prod-node-01",
			Nonce: "0123456789abcdef0123456789abcdef", Action: ActionK8sScaleWorkload,
			Parameters: ActionParameters{K8sScaleWorkload: &K8sScaleWorkloadParams{Namespace: "apps", Kind: K8sKindStatefulSet, Name: "worker", Replicas: 0}},
			IssuedAt:   now, ExpiresAt: now.Add(5 * time.Minute), Signature: dummySig,
		},
		{
			TaskID: "task-k8s-3", TargetAgentID: "k8s-prod-node-01",
			Nonce: "0123456789abcdef0123456789abcdef", Action: ActionK8sApplyNetworkPolicy,
			Parameters: ActionParameters{K8sApplyNetworkPolicy: &K8sApplyNetworkPolicyParams{
				Namespace: "apps", PolicyName: "isolate-api", PodSelectorKey: "app.kubernetes.io/name", PodSelectorValue: "api", DenyIngress: true,
			}},
			IssuedAt: now, ExpiresAt: now.Add(5 * time.Minute), Signature: dummySig,
		},
	}
	for _, tk := range k8sTasks {
		if err := tk.Validate(); err != nil {
			t.Fatalf("valid K8s task %s failed Validate(): %v", tk.TaskID, err)
		}
	}
	badScale := k8sTasks[1]
	badScale.Parameters = ActionParameters{K8sScaleWorkload: &K8sScaleWorkloadParams{Namespace: "apps", Kind: K8sKindDaemonSet, Name: "agent", Replicas: 0}}
	if err := badScale.Validate(); !errors.Is(err, ErrInvalidActionParams) {
		t.Fatalf("expected ErrInvalidActionParams scaling DaemonSet, got %v", err)
	}
	badNP := k8sTasks[2]
	badNP.Parameters = ActionParameters{K8sApplyNetworkPolicy: &K8sApplyNetworkPolicyParams{
		Namespace: "apps", PolicyName: "noop", PodSelectorKey: "app", PodSelectorValue: "api",
	}}
	if err := badNP.Validate(); !errors.Is(err, ErrInvalidActionParams) {
		t.Fatalf("expected ErrInvalidActionParams for netpol with no deny flags, got %v", err)
	}

	req := CreateEnrollmentTokenRequest{
		Role: "role:starfort", Platform: EnrollPlatformKubernetes,
		ClusterName: "prod-eu", AllowedK8sNamespaces: []string{"apps"},
		TTLSeconds: 3600, MaxUses: 10,
	}
	if err := req.Validate(); err != nil {
		t.Fatalf("valid CreateEnrollmentTokenRequest failed Validate(): %v", err)
	}
	badReq := req
	badReq.Role = "role:admin"
	if err := badReq.Validate(); err == nil {
		t.Fatalf("expected error for invalid enrollment role")
	}
	badReq = req
	badReq.MaxUses = 5000
	if err := badReq.Validate(); err == nil {
		t.Fatalf("expected error for excessive max_uses")
	}

	csrReq := EnrollCSRRequest{
		Token:    "tok-0123456789abcdef",
		AgentID:  "k8s-node-01",
		CSRPEM:   "-----BEGIN CERTIFICATE REQUEST-----\nMII=\n-----END CERTIFICATE REQUEST-----\n",
		Platform: EnrollPlatformKubernetes,
	}
	if err := csrReq.Validate(); err != nil {
		t.Fatalf("valid EnrollCSRRequest failed Validate(): %v", err)
	}
	badCSR := csrReq
	badCSR.CSRPEM = "not-a-csr"
	if err := badCSR.Validate(); err == nil {
		t.Fatalf("expected error for invalid CSR PEM")
	}
}
