package agent

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tekdwn/Vauban/internal/correlator"
	"github.com/tekdwn/Vauban/internal/server"
	"github.com/tekdwn/Vauban/internal/starfort/collector"
	"github.com/tekdwn/Vauban/internal/starfort/config"
	"github.com/tekdwn/Vauban/internal/starfort/executor"
	"github.com/tekdwn/Vauban/internal/store"
	"github.com/tekdwn/Vauban/pkg/crypto"
	"github.com/tekdwn/Vauban/pkg/protocol"
)

type noopCollectorRunner struct{}

func (noopCollectorRunner) Run(_ context.Context, _ string, _ ...string) ([]byte, error) {
	return nil, nil
}

type recordingExecRunner struct {
	executed []string
}

func (r *recordingExecRunner) Run(_ context.Context, binary string, args ...string) ([]byte, error) {
	r.executed = append(r.executed, binary+" "+strings.Join(args, " "))
	return []byte("done"), nil
}

func TestStarfortAgentMTLSReadOnlyVsRemediationLoop(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// 1. Spin up real ControlPlane with in-memory SQLite and strict TLS 1.3 mTLS.
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer st.Close()

	ca, err := crypto.NewRootCA("Vauban Starfort Test CA", 24*time.Hour)
	if err != nil {
		t.Fatalf("NewRootCA: %v", err)
	}
	issuingCA, _, _, err := ca.IssueIntermediateCA("Vauban Issuing CA", 30*24*time.Hour)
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
	srvTLSCert, _ := srvIssued.TLSCertificate()
	srvTLSConfig, err := crypto.BuildServerTLSConfig(ca.CertPool(), srvTLSCert)
	if err != nil {
		t.Fatalf("BuildServerTLSConfig: %v", err)
	}

	// Issue a short-lived starfort cert near expiration (< 1/3 lifetime left) to exercise
	// automated mTLS CSR renewal + live hot-reload without daemon restart!
	now := time.Now().UTC()
	starfortIssued, err := issuingCA.IssueCertificate(crypto.IssueCertOptions{
		CommonName: "starfort-node-01",
		Role:       crypto.RoleStarfort,
		NotBefore:  now.Add(-20 * time.Hour),
		Validity:   24 * time.Hour, // 4h left (< 8h = 1/3 of 24h) -> triggers auto-renewal!
	})
	if err != nil {
		t.Fatalf("issue starfort cert: %v", err)
	}
	initialSerial := crypto.CertificateSerialHex(starfortIssued.Certificate)

	adminPub, adminPriv, err := crypto.GenerateEd25519KeyPair()
	if err != nil {
		t.Fatalf("GenerateEd25519KeyPair: %v", err)
	}

	cp, err := server.New(server.Config{
		Store:           st,
		Correlator:      correlator.New(st, nil),
		AgentTLSConfig:  srvTLSConfig,
		AdminToken:      "starfort-agent-test-admin-token",
		AdminEd25519Pub: adminPub,
		IssuingCA:       issuingCA,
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
	go func() { _ = cp.ServeListeners(ctx, agentLn, adminLn) }()

	// 2. Write starfort config and PEM credentials into TempDir.
	dir := t.TempDir()
	caPath := filepath.Join(dir, "ca.crt")
	certPath := filepath.Join(dir, "starfort.crt")
	keyPath := filepath.Join(dir, "starfort.key")
	pubPath := filepath.Join(dir, "admin.pub")
	cfgPath := filepath.Join(dir, "starfort.json")

	pubPEM, _ := crypto.EncodeEd25519PublicKeyPEM(adminPub)
	_ = os.WriteFile(caPath, ca.CertPEM(), 0o600)
	_ = os.WriteFile(certPath, starfortIssued.CertPEM, 0o600)
	_ = os.WriteFile(keyPath, starfortIssued.KeyPEM, 0o600)
	_ = os.WriteFile(pubPath, pubPEM, 0o600)

	cfgObj := config.Config{
		ServerURL:           "https://" + agentLn.Addr().String(),
		ServerName:          "vauban-server.internal",
		CACertPath:          caPath,
		ClientCertPath:      certPath,
		ClientKeyPath:       keyPath,
		AdminEd25519PubPath: pubPath,
		Allowlist: config.RemediationAllowlist{
			AllowedServices:      []string{"nginx.service"},
			AllowedPackages:      []string{"openssl"},
			AllowedFirewallPorts: []uint16{443, 8443},
			PackageManager:       "apt",
			FirewallBackend:      "iptables",
		},
	}
	cfgBytes, _ := json.Marshal(cfgObj)
	_ = os.WriteFile(cfgPath, cfgBytes, 0o600)

	loadedCfg, err := config.LoadFile(cfgPath)
	if err != nil {
		t.Fatalf("config.LoadFile: %v", err)
	}

	// Synthetic /proc directory for deterministic inventory on any OS.
	procRoot := filepath.Join(dir, "proc")
	_ = os.MkdirAll(filepath.Join(procRoot, "net"), 0o755)
	_ = os.WriteFile(filepath.Join(procRoot, "net", "tcp"), []byte(
		"  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"+
			"   0: 00000000:01BB 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1001 1 0\n",
	), 0o644)
	le := true
	coll := collector.New(collector.Options{
		ProcRoot:     procRoot,
		HostnameFn:   func() (string, error) { return "node01.internal.vauban.local", nil },
		Runner:       noopCollectorRunner{},
		LittleEndian: &le,
	})

	// 3. Enqueue a validly signed task and run starfort in default --read-only=true mode.
	task1 := protocol.SignedRemediationTask{
		TaskID:        "task-agent-ro-1",
		TargetAgentID: "starfort-node-01",
		Action:        protocol.ActionReloadService,
		Parameters: protocol.ActionParameters{
			ReloadService: &protocol.ReloadServiceParams{UnitName: "nginx.service"},
		},
		IssuedAt:  now.Add(-5 * time.Second),
		ExpiresAt: now.Add(10 * time.Minute),
	}
	_ = crypto.SignRemediationTask(adminPriv, &task1)
	if err := st.EnqueueRemediationTask(ctx, task1); err != nil {
		t.Fatalf("EnqueueRemediationTask(task1): %v", err)
	}

	roAgent, err := New(loadedCfg, true, Options{Collector: coll})
	if err != nil {
		t.Fatalf("agent.New(readOnly=true): %v", err)
	}
	// Mutate caller slice after agent.New to verify defensive slice copying.
	loadedCfg.Allowlist.AllowedServices[0] = "tampered.service"
	if err := roAgent.PollOnce(ctx); err != nil {
		t.Fatalf("roAgent.PollOnce: %v", err)
	}
	loadedCfg.Allowlist.AllowedServices[0] = "nginx.service"
	// Verify automated mTLS CSR renewal + live hot-reload rotated the active leaf certificate!
	if roAgent.ActiveCertificateSerialHex() == initialSerial {
		t.Fatalf("expected starfort to auto-renew and hot-reload expiring certificate via Intermediate Issuing CA")
	}

	// Confirm inventory (including HostRemediationCapabilities) was pushed AND preserved via GET /api/v1/admin/inventories,
	// and task1 was rejected as "failed" due to read-only mode.
	storedInv, err := st.GetHostInventory(ctx, "starfort-node-01")
	if err != nil || len(storedInv.ListeningSockets) != 1 || storedInv.ListeningSockets[0].Port != 443 {
		t.Fatalf("expected stored HostInventory with port 443, got %+v (err=%v)", storedInv, err)
	}
	if storedInv.Remediation == nil || !storedInv.Remediation.ReadOnly ||
		len(storedInv.Remediation.AllowedServices) != 1 || storedInv.Remediation.AllowedServices[0] != "nginx.service" ||
		len(storedInv.Remediation.AllowedPackages) != 1 || storedInv.Remediation.AllowedPackages[0] != "openssl" ||
		len(storedInv.Remediation.AllowedFirewallPorts) != 2 || storedInv.Remediation.AllowedFirewallPorts[0] != 443 ||
		storedInv.Remediation.FirewallBackend != "iptables" || storedInv.Remediation.PackageManager != "apt" {
		t.Fatalf("unexpected stored HostInventory.Remediation in read-only mode: %+v", storedInv.Remediation)
	}

	adminReq, err := http.NewRequest(http.MethodGet, "http://"+adminLn.Addr().String()+"/api/v1/admin/inventories", nil)
	if err != nil {
		t.Fatalf("http.NewRequest: %v", err)
	}
	adminReq.Header.Set("Authorization", "Bearer starfort-agent-test-admin-token")
	adminResp, err := (&http.Client{Timeout: 5 * time.Second}).Do(adminReq)
	if err != nil {
		t.Fatalf("GET /api/v1/admin/inventories: %v", err)
	}
	adminBody, _ := io.ReadAll(adminResp.Body)
	_ = adminResp.Body.Close()
	if adminResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/admin/inventories status=%d body=%s", adminResp.StatusCode, string(adminBody))
	}
	var invList struct {
		Inventories []protocol.HostInventory `json:"inventories"`
	}
	if err := json.Unmarshal(adminBody, &invList); err != nil || len(invList.Inventories) != 1 || invList.Inventories[0].Remediation == nil || !invList.Inventories[0].Remediation.ReadOnly {
		t.Fatalf("expected GET /api/v1/admin/inventories to preserve HostInventory.Remediation, got %s (err=%v)", string(adminBody), err)
	}
	tasks, err := st.ListRemediationTasks(ctx)
	if err != nil || len(tasks) != 1 || tasks[0].Status != string(protocol.TaskStatusFailed) {
		t.Fatalf("expected task1 marked failed in --read-only mode, got %+v (err=%v)", tasks, err)
	}

	// 4. Now run with --read-only=false and verify signed allowlisted task executes and reports succeeded.
	task2 := protocol.SignedRemediationTask{
		TaskID:        "task-agent-rw-2",
		TargetAgentID: "starfort-node-01",
		Action:        protocol.ActionReloadService,
		Parameters: protocol.ActionParameters{
			ReloadService: &protocol.ReloadServiceParams{UnitName: "nginx.service"},
		},
		IssuedAt:  now.Add(-5 * time.Second),
		ExpiresAt: now.Add(10 * time.Minute),
	}
	_ = crypto.SignRemediationTask(adminPriv, &task2)
	if err := st.EnqueueRemediationTask(ctx, task2); err != nil {
		t.Fatalf("EnqueueRemediationTask(task2): %v", err)
	}

	// Medium #4 regression: --read-only=false MUST fail to start if NonceStatePath is unset!
	if _, err := New(loadedCfg, false, Options{Collector: coll}); err == nil {
		t.Fatalf("expected agent.New(readOnly=false) without NonceStatePath to fail with ErrNonceStatePathRequired")
	}
	loadedCfg.NonceStatePath = filepath.Join(dir, "nonces.json")

	recRunner := &recordingExecRunner{}
	rwExec, err := executor.New("starfort-node-01", adminPub, false, loadedCfg.Allowlist, executor.WithRunner(recRunner), executor.WithNonceStateFile(loadedCfg.NonceStatePath))
	if err != nil {
		t.Fatalf("executor.New(readOnly=false): %v", err)
	}
	rwAgent, err := New(loadedCfg, false, Options{
		Collector: coll,
		Executor:  rwExec,
	})
	if err != nil {
		t.Fatalf("agent.New(readOnly=false): %v", err)
	}
	if err := rwAgent.PollOnce(ctx); err != nil {
		t.Fatalf("rwAgent.PollOnce: %v", err)
	}
	if len(recRunner.executed) != 1 || recRunner.executed[0] != "/usr/bin/systemctl reload -- nginx.service" {
		t.Fatalf("unexpected executed commands: %+v", recRunner.executed)
	}
	rwInv, err := st.GetHostInventory(ctx, "starfort-node-01")
	if err != nil || rwInv.Remediation == nil || rwInv.Remediation.ReadOnly {
		t.Fatalf("expected updated HostInventory.Remediation.ReadOnly=false, got %+v (err=%v)", rwInv, err)
	}
	if rwInv.Hardening == nil {
		t.Fatalf("expected HostInventory.Hardening posture to be populated by starfort collector")
	}

	// 5. Enqueue ACTION_MANAGE_SERVICE and ACTION_REVOKE_FIREWALL_RULE and verify agent executes both.
	task3 := protocol.SignedRemediationTask{
		TaskID:        "task-agent-rw-manage-3",
		TargetAgentID: "starfort-node-01",
		Action:        protocol.ActionManageService,
		Parameters: protocol.ActionParameters{
			ManageService: &protocol.ManageServiceParams{
				UnitName:  "nginx.service",
				Operation: protocol.ServiceOpRestart,
			},
		},
		IssuedAt:  now.Add(-5 * time.Second),
		ExpiresAt: now.Add(10 * time.Minute),
	}
	_ = crypto.SignRemediationTask(adminPriv, &task3)
	if err := st.EnqueueRemediationTask(ctx, task3); err != nil {
		t.Fatalf("EnqueueRemediationTask(task3): %v", err)
	}

	task4 := protocol.SignedRemediationTask{
		TaskID:        "task-agent-rw-revoke-4",
		TargetAgentID: "starfort-node-01",
		Action:        protocol.ActionRevokeFirewallRule,
		Parameters: protocol.ActionParameters{
			RevokeFirewallRule: &protocol.ApplyFirewallRuleParams{
				Direction:  protocol.FirewallDirectionInbound,
				Decision:   protocol.FirewallDecisionDeny,
				Protocol:   protocol.ProtocolTCP,
				SourceCIDR: "0.0.0.0/0",
				Port:       8443,
			},
		},
		IssuedAt:  now.Add(-5 * time.Second),
		ExpiresAt: now.Add(10 * time.Minute),
	}
	_ = crypto.SignRemediationTask(adminPriv, &task4)
	if err := st.EnqueueRemediationTask(ctx, task4); err != nil {
		t.Fatalf("EnqueueRemediationTask(task4): %v", err)
	}

	if err := rwAgent.PollOnce(ctx); err != nil {
		t.Fatalf("rwAgent.PollOnce (manage+revoke): %v", err)
	}
	if len(recRunner.executed) != 3 ||
		recRunner.executed[1] != "/usr/bin/systemctl restart nginx.service" ||
		recRunner.executed[2] != "/usr/sbin/iptables -D INPUT -p tcp -s 0.0.0.0/0 --dport 8443 -j DROP" {
		t.Fatalf("unexpected executed commands after manage+revoke: %+v", recRunner.executed)
	}

	// Verify jitter helper stays strictly within [base*(1-jitter), base*(1+jitter)].
	base := 30 * time.Second
	for i := 0; i < 50; i++ {
		d := ComputeJitteredInterval(base, 0.2)
		if d < 24*time.Second || d > 36*time.Second {
			t.Fatalf("ComputeJitteredInterval(30s, 0.2) = %s out of [24s, 36s]", d)
		}
	}
}
