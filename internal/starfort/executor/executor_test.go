package executor

import (
	"context"
	"errors"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/tekdwn/Vauban/internal/starfort/config"
	"github.com/tekdwn/Vauban/pkg/crypto"
	"github.com/tekdwn/Vauban/pkg/protocol"
)

type recordedCommand struct {
	binary string
	args   []string
}

type mockRunner struct {
	calls []recordedCommand
}

func (m *mockRunner) Run(_ context.Context, binary string, args ...string) ([]byte, error) {
	cp := make([]string, len(args))
	copy(cp, args)
	m.calls = append(m.calls, recordedCommand{binary: binary, args: cp})
	return []byte("ok"), nil
}

func TestReadOnlyModeRejectsAllTasks(t *testing.T) {
	adminPub, adminPriv, err := crypto.GenerateEd25519KeyPair()
	if err != nil {
		t.Fatalf("GenerateEd25519KeyPair: %v", err)
	}
	now := time.Date(2026, 12, 22, 14, 20, 0, 0, time.UTC)

	allowlist := config.RemediationAllowlist{
		AllowedServices: []string{"nginx.service"},
	}
	runner := &mockRunner{}

	execRO, err := New(
		"starfort-01",
		adminPub,
		true, // --read-only enabled (default)
		allowlist,
		WithRunner(runner),
		WithClock(func() time.Time { return now }),
	)
	if err != nil {
		t.Fatalf("executor.New: %v", err)
	}

	task := protocol.SignedRemediationTask{
		TaskID:        "task-ro-001",
		TargetAgentID: "starfort-01",
		Action:        protocol.ActionReloadService,
		Parameters: protocol.ActionParameters{
			ReloadService: &protocol.ReloadServiceParams{UnitName: "nginx.service"},
		},
		IssuedAt:  now.Add(-10 * time.Second),
		ExpiresAt: now.Add(10 * time.Minute),
	}
	if err := crypto.SignRemediationTask(adminPriv, &task); err != nil {
		t.Fatalf("SignRemediationTask: %v", err)
	}

	if _, err := execRO.ExecuteTask(context.Background(), task); !errors.Is(err, ErrReadOnlyMode) {
		t.Fatalf("ExecuteTask in read-only mode error = %v, want ErrReadOnlyMode", err)
	}
	res := execRO.Execute(context.Background(), task)
	if res.Status != protocol.TaskStatusFailed {
		t.Fatalf("Execute() status = %q, want %q", res.Status, protocol.TaskStatusFailed)
	}
	if len(runner.calls) != 0 {
		t.Fatalf("expected 0 command executions in --read-only mode, got %+v", runner.calls)
	}
}

func TestValidateArgvBlocksShellsAndMetacharacters(t *testing.T) {
	tests := []struct {
		name    string
		binary  string
		args    []string
		wantErr error
	}{
		{
			name:    "valid absolute systemctl reload argv",
			binary:  "/usr/bin/systemctl",
			args:    []string{"reload", "--", "nginx.service"},
			wantErr: nil,
		},
		{
			name:    "blocks relative / bare binary lookup via parent PATH",
			binary:  "systemctl",
			args:    []string{"reload", "--", "nginx.service"},
			wantErr: ErrUnsafeArgument,
		},
		{
			name:    "blocks /bin/sh directly",
			binary:  "/bin/sh",
			args:    []string{"-c", "systemctl reload nginx"},
			wantErr: ErrForbiddenBinary,
		},
		{
			name:    "blocks bash interpreter",
			binary:  "/usr/bin/bash",
			args:    []string{"-c", "id"},
			wantErr: ErrForbiddenBinary,
		},
		{
			name:    "blocks powershell interpreter",
			binary:  "powershell",
			args:    []string{"-Command", "whoami"},
			wantErr: ErrForbiddenBinary,
		},
		{
			name:    "blocks semicolon command chaining in argument",
			binary:  "/usr/bin/systemctl",
			args:    []string{"reload", "--", "nginx.service;id"},
			wantErr: ErrUnsafeArgument,
		},
		{
			name:    "blocks command substitution in argument",
			binary:  "/usr/bin/apt-get",
			args:    []string{"install", "-y", "$(curl_evil)"},
			wantErr: ErrUnsafeArgument,
		},
		{
			name:    "blocks newline injection in argument",
			binary:  "/usr/sbin/ufw",
			args:    []string{"deny", "in\nallow"},
			wantErr: ErrUnsafeArgument,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateArgv(tc.binary, tc.args...)
			if tc.wantErr == nil {
				if err != nil {
					t.Fatalf("ValidateArgv unexpected error: %v", err)
				}
				return
			}
			if err == nil || !errors.Is(err, tc.wantErr) {
				t.Fatalf("ValidateArgv error = %v, want %v", err, tc.wantErr)
			}
		})
	}
}

func TestAllowlistArgumentSanitizationAndReplayRejection(t *testing.T) {
	adminPub, adminPriv, err := crypto.GenerateEd25519KeyPair()
	if err != nil {
		t.Fatalf("GenerateEd25519KeyPair: %v", err)
	}
	now := time.Date(2026, 12, 22, 14, 25, 0, 0, time.UTC)

	allowlist := config.RemediationAllowlist{
		AllowedServices:      []string{"nginx.service"},
		AllowedPackages:      []string{"openssl"},
		AllowedFirewallPorts: []uint16{5432},
		PackageManager:       "apt",
		FirewallBackend:      "ufw",
	}

	nonceFile := filepath.Join(t.TempDir(), "executed_nonces.json")
	runner := &mockRunner{}
	execRW, err := New(
		"starfort-01",
		adminPub,
		false, // remediation explicitly enabled
		allowlist,
		WithRunner(runner),
		WithClock(func() time.Time { return now }),
		WithNonceStateFile(nonceFile),
	)
	if err != nil {
		t.Fatalf("executor.New: %v", err)
	}

	sign := func(t *testing.T, tk protocol.SignedRemediationTask) protocol.SignedRemediationTask {
		t.Helper()
		if err := crypto.SignRemediationTask(adminPriv, &tk); err != nil {
			t.Fatalf("SignRemediationTask(%s): %v", tk.TaskID, err)
		}
		return tk
	}

	// 1. Execute all three allowlisted ActionTypes and verify exact shell-free argv.
	validCases := []struct {
		name     string
		task     protocol.SignedRemediationTask
		wantBin  string
		wantArgs []string
	}{
		{
			name: "allowlisted ACTION_RELOAD_SERVICE",
			task: sign(t, protocol.SignedRemediationTask{
				TaskID:        "task-exec-svc-1",
				TargetAgentID: "starfort-01",
				Action:        protocol.ActionReloadService,
				Parameters: protocol.ActionParameters{
					ReloadService: &protocol.ReloadServiceParams{UnitName: "nginx.service"},
				},
				IssuedAt:  now,
				ExpiresAt: now.Add(5 * time.Minute),
			}),
			wantBin:  "/usr/bin/systemctl",
			wantArgs: []string{"reload", "--", "nginx.service"},
		},
		{
			name: "allowlisted ACTION_UPDATE_PACKAGE",
			task: sign(t, protocol.SignedRemediationTask{
				TaskID:        "task-exec-pkg-1",
				TargetAgentID: "starfort-01",
				Action:        protocol.ActionUpdatePackage,
				Parameters: protocol.ActionParameters{
					UpdatePackage: &protocol.UpdatePackageParams{
						PackageName:   "openssl",
						TargetVersion: "3.0.15-1~deb12u1",
					},
				},
				IssuedAt:  now,
				ExpiresAt: now.Add(5 * time.Minute),
			}),
			wantBin: "/usr/bin/apt-get",
			wantArgs: []string{
				"install",
				"-y",
				"--only-upgrade",
				"-o", "Dpkg::Options::=--force-confdef",
				"-o", "Dpkg::Options::=--force-confold",
				"--",
				"openssl=3.0.15-1~deb12u1",
			},
		},
		{
			name: "allowlisted ACTION_APPLY_FIREWALL_RULE",
			task: sign(t, protocol.SignedRemediationTask{
				TaskID:        "task-exec-fw-1",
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
				IssuedAt:  now,
				ExpiresAt: now.Add(5 * time.Minute),
			}),
			wantBin:  "/usr/sbin/ufw",
			wantArgs: []string{"insert", "1", "deny", "in", "proto", "tcp", "from", "0.0.0.0/0", "to", "any", "port", "5432"},
		},
	}

	var firstExecutedTask protocol.SignedRemediationTask
	for i, tc := range validCases {
		t.Run(tc.name, func(t *testing.T) {
			before := len(runner.calls)
			if _, err := execRW.ExecuteTask(context.Background(), tc.task); err != nil {
				t.Fatalf("ExecuteTask unexpected error: %v", err)
			}
			if len(runner.calls) != before+1 {
				t.Fatalf("expected 1 command execution, got %d", len(runner.calls)-before)
			}
			got := runner.calls[before]
			if got.binary != tc.wantBin || !reflect.DeepEqual(got.args, tc.wantArgs) {
				t.Fatalf("executed %s %v, want %s %v", got.binary, got.args, tc.wantBin, tc.wantArgs)
			}
		})
		if i == 0 {
			firstExecutedTask = tc.task
		}
	}

	// 2. Verify non-allowlisted resources are rejected even with a valid offline admin Ed25519 signature.
	nonAllowlistedCases := []struct {
		name string
		task protocol.SignedRemediationTask
	}{
		{
			name: "rejects signed service not in allowed_services",
			task: sign(t, protocol.SignedRemediationTask{
				TaskID:        "task-deny-svc",
				TargetAgentID: "starfort-01",
				Action:        protocol.ActionReloadService,
				Parameters: protocol.ActionParameters{
					ReloadService: &protocol.ReloadServiceParams{UnitName: "sshd.service"},
				},
				IssuedAt:  now,
				ExpiresAt: now.Add(5 * time.Minute),
			}),
		},
		{
			name: "rejects signed package not in allowed_packages",
			task: sign(t, protocol.SignedRemediationTask{
				TaskID:        "task-deny-pkg",
				TargetAgentID: "starfort-01",
				Action:        protocol.ActionUpdatePackage,
				Parameters: protocol.ActionParameters{
					UpdatePackage: &protocol.UpdatePackageParams{PackageName: "curl", TargetVersion: "8.5.0"},
				},
				IssuedAt:  now,
				ExpiresAt: now.Add(5 * time.Minute),
			}),
		},
		{
			name: "rejects signed firewall port not in allowed_firewall_ports",
			task: sign(t, protocol.SignedRemediationTask{
				TaskID:        "task-deny-fw",
				TargetAgentID: "starfort-01",
				Action:        protocol.ActionApplyFirewallRule,
				Parameters: protocol.ActionParameters{
					ApplyFirewallRule: &protocol.ApplyFirewallRuleParams{
						Direction:  protocol.FirewallDirectionInbound,
						Decision:   protocol.FirewallDecisionDeny,
						Protocol:   protocol.ProtocolTCP,
						SourceCIDR: "0.0.0.0/0",
						Port:       22,
					},
				},
				IssuedAt:  now,
				ExpiresAt: now.Add(5 * time.Minute),
			}),
		},
	}

	callsBeforeDenials := len(runner.calls)
	for _, tc := range nonAllowlistedCases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := execRW.ExecuteTask(context.Background(), tc.task); !errors.Is(err, ErrNotAllowlisted) {
				t.Fatalf("ExecuteTask error = %v, want ErrNotAllowlisted", err)
			}
		})
	}
	if len(runner.calls) != callsBeforeDenials {
		t.Fatalf("expected 0 executions on non-allowlisted tasks")
	}

	// 3. Verify shell metacharacter / flag injection payload mutated onto task is blocked.
	injectedTask := firstExecutedTask
	injectedTask.TaskID = "task-injected-01"
	injectedTask.Nonce = "abcdef0123456789abcdef0123456789"
	injectedTask.Parameters = protocol.ActionParameters{
		ReloadService: &protocol.ReloadServiceParams{UnitName: "nginx.service && cat /etc/shadow"},
	}
	if _, err := execRW.ExecuteTask(context.Background(), injectedTask); !errors.Is(err, protocol.ErrShellMetacharDetected) {
		t.Fatalf("expected ErrShellMetacharDetected on injected task, got %v", err)
	}

	// 4. Verify in-memory replay rejection AND persistent replay rejection across Executor restart!
	if _, err := execRW.ExecuteTask(context.Background(), firstExecutedTask); !errors.Is(err, crypto.ErrTaskReplayed) {
		t.Fatalf("expected in-memory ErrTaskReplayed, got %v", err)
	}

	restartedRunner := &mockRunner{}
	restartedExec, err := New(
		"starfort-01",
		adminPub,
		false,
		allowlist,
		WithRunner(restartedRunner),
		WithClock(func() time.Time { return now.Add(1 * time.Minute) }),
		WithNonceStateFile(nonceFile),
	)
	if err != nil {
		t.Fatalf("restarted executor.New: %v", err)
	}
	if _, err := restartedExec.ExecuteTask(context.Background(), firstExecutedTask); !errors.Is(err, crypto.ErrTaskReplayed) {
		t.Fatalf("expected persistent ErrTaskReplayed after daemon restart, got %v", err)
	}
	if len(restartedRunner.calls) != 0 {
		t.Fatalf("expected 0 command runs on replayed task after restart")
	}
}

func TestIPTablesBackendIPv4AndIPv6Selection(t *testing.T) {
	adminPub, adminPriv, _ := crypto.GenerateEd25519KeyPair()
	now := time.Date(2026, 12, 22, 14, 30, 0, 0, time.UTC)

	runner := &mockRunner{}
	execIPTables, err := New(
		"starfort-01",
		adminPub,
		false,
		config.RemediationAllowlist{
			AllowedFirewallPorts: []uint16{443},
			FirewallBackend:      "iptables",
		},
		WithRunner(runner),
		WithClock(func() time.Time { return now }),
	)
	if err != nil {
		t.Fatalf("executor.New: %v", err)
	}

	v6Task := protocol.SignedRemediationTask{
		TaskID:        "task-ip6tables-01",
		TargetAgentID: "starfort-01",
		Action:        protocol.ActionApplyFirewallRule,
		Parameters: protocol.ActionParameters{
			ApplyFirewallRule: &protocol.ApplyFirewallRuleParams{
				Direction:  protocol.FirewallDirectionInbound,
				Decision:   protocol.FirewallDecisionDeny,
				Protocol:   protocol.ProtocolTCP,
				SourceCIDR: "2001:db8::/32",
				Port:       443,
			},
		},
		IssuedAt:  now,
		ExpiresAt: now.Add(5 * time.Minute),
	}
	_ = crypto.SignRemediationTask(adminPriv, &v6Task)

	if _, err := execIPTables.ExecuteTask(context.Background(), v6Task); err != nil {
		t.Fatalf("ExecuteTask(v6Task): %v", err)
	}
	wantArgs := []string{"-I", "INPUT", "1", "-p", "tcp", "-s", "2001:db8::/32", "--dport", "443", "-j", "DROP"}
	if len(runner.calls) != 1 || runner.calls[0].binary != "/usr/sbin/ip6tables" || !reflect.DeepEqual(runner.calls[0].args, wantArgs) {
		t.Fatalf("got %+v, want /usr/sbin/ip6tables %v", runner.calls, wantArgs)
	}
}

type failingRunner struct {
	out []byte
	err error
}

func (f failingRunner) Run(_ context.Context, _ string, _ ...string) ([]byte, error) {
	return f.out, f.err
}

func TestExecuteIncludesSanitizedStderrOnCommandFailure(t *testing.T) {
	adminPub, adminPriv, _ := crypto.GenerateEd25519KeyPair()
	now := time.Date(2026, 12, 22, 14, 35, 0, 0, time.UTC)

	execFail, err := New(
		"starfort-01",
		adminPub,
		false,
		config.RemediationAllowlist{
			AllowedFirewallPorts: []uint16{9090},
			FirewallBackend:      "iptables",
		},
		WithRunner(failingRunner{
			out: []byte("iptables: Failed to initialize nft: Address family not supported by protocol\n"),
			err: errors.New("exit status 1"),
		}),
		WithClock(func() time.Time { return now }),
	)
	if err != nil {
		t.Fatalf("executor.New: %v", err)
	}

	task := protocol.SignedRemediationTask{
		TaskID:        "task-fail-nft-01",
		TargetAgentID: "starfort-01",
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
		ExpiresAt: now.Add(5 * time.Minute),
	}
	_ = crypto.SignRemediationTask(adminPriv, &task)

	res := execFail.Execute(context.Background(), task)
	if res.Status != protocol.TaskStatusFailed {
		t.Fatalf("status = %q, want %q", res.Status, protocol.TaskStatusFailed)
	}
	if want := "Address family not supported by protocol"; !reflect.DeepEqual(true, len(res.Detail) > 0 && containsSubstr(res.Detail, want)) {
		t.Fatalf("detail = %q, expected substring %q", res.Detail, want)
	}
}

func containsSubstr(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

func TestRevokeFirewallRuleAndManageServiceActions(t *testing.T) {
	adminPub, adminPriv, err := crypto.GenerateEd25519KeyPair()
	if err != nil {
		t.Fatalf("GenerateEd25519KeyPair: %v", err)
	}
	now := time.Date(2026, 12, 27, 21, 0, 0, 0, time.UTC)

	sign := func(t *testing.T, tk protocol.SignedRemediationTask) protocol.SignedRemediationTask {
		t.Helper()
		if err := crypto.SignRemediationTask(adminPriv, &tk); err != nil {
			t.Fatalf("SignRemediationTask(%s): %v", tk.TaskID, err)
		}
		return tk
	}

	// 1. Read-only mode must reject both ACTION_REVOKE_FIREWALL_RULE and ACTION_MANAGE_SERVICE.
	roRunner := &mockRunner{}
	execRO, err := New(
		"starfort-01",
		adminPub,
		true,
		config.RemediationAllowlist{
			AllowedServices:      []string{"nginx.service"},
			AllowedFirewallPorts: []uint16{9090},
			FirewallBackend:      "iptables",
		},
		WithRunner(roRunner),
		WithClock(func() time.Time { return now }),
	)
	if err != nil {
		t.Fatalf("executor.New(RO): %v", err)
	}

	roRevoke := sign(t, protocol.SignedRemediationTask{
		TaskID:        "task-ro-revoke-01",
		TargetAgentID: "starfort-01",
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
		ExpiresAt: now.Add(5 * time.Minute),
	})
	if _, err := execRO.ExecuteTask(context.Background(), roRevoke); !errors.Is(err, ErrReadOnlyMode) {
		t.Fatalf("expected ErrReadOnlyMode for revoke in read-only mode, got %v", err)
	}

	roManage := sign(t, protocol.SignedRemediationTask{
		TaskID:        "task-ro-manage-01",
		TargetAgentID: "starfort-01",
		Action:        protocol.ActionManageService,
		Parameters: protocol.ActionParameters{
			ManageService: &protocol.ManageServiceParams{
				UnitName:  "nginx.service",
				Operation: protocol.ServiceOpRestart,
			},
		},
		IssuedAt:  now,
		ExpiresAt: now.Add(5 * time.Minute),
	})
	if _, err := execRO.ExecuteTask(context.Background(), roManage); !errors.Is(err, ErrReadOnlyMode) {
		t.Fatalf("expected ErrReadOnlyMode for manage_service in read-only mode, got %v", err)
	}
	if len(roRunner.calls) != 0 {
		t.Fatalf("expected 0 calls in read-only mode, got %+v", roRunner.calls)
	}

	// 2. iptables / ip6tables ACTION_REVOKE_FIREWALL_RULE + ACTION_MANAGE_SERVICE (reload, restart, stop).
	iptRunner := &mockRunner{}
	execIPT, err := New(
		"starfort-01",
		adminPub,
		false,
		config.RemediationAllowlist{
			AllowedServices:      []string{"nginx.service", "vauban-demo.service"},
			AllowedFirewallPorts: []uint16{9090, 8443},
			FirewallBackend:      "iptables",
		},
		WithRunner(iptRunner),
		WithClock(func() time.Time { return now }),
	)
	if err != nil {
		t.Fatalf("executor.New(iptables): %v", err)
	}

	iptCases := []struct {
		name     string
		task     protocol.SignedRemediationTask
		wantBin  string
		wantArgs []string
	}{
		{
			name: "iptables IPv4 inbound deny revoke (-D INPUT ... -j DROP)",
			task: sign(t, protocol.SignedRemediationTask{
				TaskID:        "task-revoke-ipt-v4-deny",
				TargetAgentID: "starfort-01",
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
				ExpiresAt: now.Add(5 * time.Minute),
			}),
			wantBin:  "/usr/sbin/iptables",
			wantArgs: []string{"-D", "INPUT", "-p", "tcp", "-s", "0.0.0.0/0", "--dport", "9090", "-j", "DROP"},
		},
		{
			name: "ip6tables IPv6 outbound allow revoke (-D OUTPUT ... -j ACCEPT)",
			task: sign(t, protocol.SignedRemediationTask{
				TaskID:        "task-revoke-ipt-v6-allow",
				TargetAgentID: "starfort-01",
				Action:        protocol.ActionRevokeFirewallRule,
				Parameters: protocol.ActionParameters{
					RevokeFirewallRule: &protocol.ApplyFirewallRuleParams{
						Direction:  protocol.FirewallDirectionOutbound,
						Decision:   protocol.FirewallDecisionAllow,
						Protocol:   protocol.ProtocolUDP,
						SourceCIDR: "2001:db8::/32",
						Port:       8443,
					},
				},
				IssuedAt:  now,
				ExpiresAt: now.Add(5 * time.Minute),
			}),
			wantBin:  "/usr/sbin/ip6tables",
			wantArgs: []string{"-D", "OUTPUT", "-p", "udp", "-s", "2001:db8::/32", "--dport", "8443", "-j", "ACCEPT"},
		},
		{
			name: "manage_service reload",
			task: sign(t, protocol.SignedRemediationTask{
				TaskID:        "task-manage-reload",
				TargetAgentID: "starfort-01",
				Action:        protocol.ActionManageService,
				Parameters: protocol.ActionParameters{
					ManageService: &protocol.ManageServiceParams{
						UnitName:  "nginx.service",
						Operation: protocol.ServiceOpReload,
					},
				},
				IssuedAt:  now,
				ExpiresAt: now.Add(5 * time.Minute),
			}),
			wantBin:  "/usr/bin/systemctl",
			wantArgs: []string{"reload", "nginx.service"},
		},
		{
			name: "manage_service restart",
			task: sign(t, protocol.SignedRemediationTask{
				TaskID:        "task-manage-restart",
				TargetAgentID: "starfort-01",
				Action:        protocol.ActionManageService,
				Parameters: protocol.ActionParameters{
					ManageService: &protocol.ManageServiceParams{
						UnitName:  "vauban-demo.service",
						Operation: protocol.ServiceOpRestart,
					},
				},
				IssuedAt:  now,
				ExpiresAt: now.Add(5 * time.Minute),
			}),
			wantBin:  "/usr/bin/systemctl",
			wantArgs: []string{"restart", "vauban-demo.service"},
		},
		{
			name: "manage_service stop",
			task: sign(t, protocol.SignedRemediationTask{
				TaskID:        "task-manage-stop",
				TargetAgentID: "starfort-01",
				Action:        protocol.ActionManageService,
				Parameters: protocol.ActionParameters{
					ManageService: &protocol.ManageServiceParams{
						UnitName:  "vauban-demo.service",
						Operation: protocol.ServiceOpStop,
					},
				},
				IssuedAt:  now,
				ExpiresAt: now.Add(5 * time.Minute),
			}),
			wantBin:  "/usr/bin/systemctl",
			wantArgs: []string{"stop", "vauban-demo.service"},
		},
	}

	for _, tc := range iptCases {
		t.Run(tc.name, func(t *testing.T) {
			before := len(iptRunner.calls)
			if _, err := execIPT.ExecuteTask(context.Background(), tc.task); err != nil {
				t.Fatalf("ExecuteTask(%s): %v", tc.name, err)
			}
			got := iptRunner.calls[before]
			if got.binary != tc.wantBin || !reflect.DeepEqual(got.args, tc.wantArgs) {
				t.Fatalf("got %s %v, want %s %v", got.binary, got.args, tc.wantBin, tc.wantArgs)
			}
		})
	}

	// 3. ufw ACTION_REVOKE_FIREWALL_RULE argv verification.
	ufwRunner := &mockRunner{}
	execUFW, err := New(
		"starfort-01",
		adminPub,
		false,
		config.RemediationAllowlist{
			AllowedFirewallPorts: []uint16{5432},
			FirewallBackend:      "ufw",
		},
		WithRunner(ufwRunner),
		WithClock(func() time.Time { return now }),
	)
	if err != nil {
		t.Fatalf("executor.New(ufw): %v", err)
	}
	ufwRevoke := sign(t, protocol.SignedRemediationTask{
		TaskID:        "task-revoke-ufw-5432",
		TargetAgentID: "starfort-01",
		Action:        protocol.ActionRevokeFirewallRule,
		Parameters: protocol.ActionParameters{
			RevokeFirewallRule: &protocol.ApplyFirewallRuleParams{
				Direction:  protocol.FirewallDirectionInbound,
				Decision:   protocol.FirewallDecisionDeny,
				Protocol:   protocol.ProtocolTCP,
				SourceCIDR: "0.0.0.0/0",
				Port:       5432,
			},
		},
		IssuedAt:  now,
		ExpiresAt: now.Add(5 * time.Minute),
	})
	if _, err := execUFW.ExecuteTask(context.Background(), ufwRevoke); err != nil {
		t.Fatalf("ExecuteTask(ufwRevoke): %v", err)
	}
	wantUFWArgs := []string{"delete", "deny", "in", "proto", "tcp", "from", "0.0.0.0/0", "to", "any", "port", "5432"}
	if len(ufwRunner.calls) != 1 || ufwRunner.calls[0].binary != "/usr/sbin/ufw" || !reflect.DeepEqual(ufwRunner.calls[0].args, wantUFWArgs) {
		t.Fatalf("got %+v, want /usr/sbin/ufw %v", ufwRunner.calls, wantUFWArgs)
	}

	// 4. Allowlist rejections & invalid service operation rejection.
	denyPortRevoke := sign(t, protocol.SignedRemediationTask{
		TaskID:        "task-revoke-non-allowlisted-port",
		TargetAgentID: "starfort-01",
		Action:        protocol.ActionRevokeFirewallRule,
		Parameters: protocol.ActionParameters{
			RevokeFirewallRule: &protocol.ApplyFirewallRuleParams{
				Direction:  protocol.FirewallDirectionInbound,
				Decision:   protocol.FirewallDecisionDeny,
				Protocol:   protocol.ProtocolTCP,
				SourceCIDR: "0.0.0.0/0",
				Port:       22, // Not in AllowedFirewallPorts
			},
		},
		IssuedAt:  now,
		ExpiresAt: now.Add(5 * time.Minute),
	})
	if _, err := execIPT.ExecuteTask(context.Background(), denyPortRevoke); !errors.Is(err, ErrNotAllowlisted) {
		t.Fatalf("expected ErrNotAllowlisted for port 22 revoke, got %v", err)
	}

	denySvcManage := sign(t, protocol.SignedRemediationTask{
		TaskID:        "task-manage-non-allowlisted-svc",
		TargetAgentID: "starfort-01",
		Action:        protocol.ActionManageService,
		Parameters: protocol.ActionParameters{
			ManageService: &protocol.ManageServiceParams{
				UnitName:  "sshd.service", // Not in AllowedServices
				Operation: protocol.ServiceOpRestart,
			},
		},
		IssuedAt:  now,
		ExpiresAt: now.Add(5 * time.Minute),
	})
	if _, err := execIPT.ExecuteTask(context.Background(), denySvcManage); !errors.Is(err, ErrNotAllowlisted) {
		t.Fatalf("expected ErrNotAllowlisted for sshd.service manage, got %v", err)
	}

	// Mutate operation to an unsupported enum value ("enable") and verify validation rejects it before exec.
	invalidOpTask := iptCases[2].task
	invalidOpTask.TaskID = "task-manage-invalid-op"
	invalidOpTask.Nonce = "11223344556677889900aabbccddeeff"
	invalidOpTask.Parameters = protocol.ActionParameters{
		ManageService: &protocol.ManageServiceParams{
			UnitName:  "nginx.service",
			Operation: protocol.ServiceOperation("enable"),
		},
	}
	callsBeforeInvalid := len(iptRunner.calls)
	if _, err := execIPT.ExecuteTask(context.Background(), invalidOpTask); !errors.Is(err, protocol.ErrInvalidActionParams) {
		t.Fatalf("expected ErrInvalidActionParams for invalid operation 'enable', got %v", err)
	}
	if len(iptRunner.calls) != callsBeforeInvalid {
		t.Fatalf("expected 0 command executions for invalid operation")
	}
}
