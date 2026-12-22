// Package agent implements starfort's outbound-only mTLS polling loop (Invariant 1),
// pushing host inventory snapshots to vauban-server and pulling pending signed
// remediation tasks on a jittered schedule.
package agent

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/tekdwn/Vauban/internal/starfort/collector"
	"github.com/tekdwn/Vauban/internal/starfort/config"
	"github.com/tekdwn/Vauban/internal/starfort/executor"
	"github.com/tekdwn/Vauban/pkg/crypto"
	"github.com/tekdwn/Vauban/pkg/protocol"
)

const agentVersion = "0.3.0"

// Options allows injecting custom collectors, executors, clocks, or log writers in tests.
type Options struct {
	Collector *collector.Collector
	Executor  *executor.Executor
	LogOut    io.Writer
	NowFn     func() time.Time
}

// Agent coordinates outbound mTLS polling, inventory push, and verified task execution.
type Agent struct {
	agentID      string
	serverURL    string
	pollInterval time.Duration
	pollJitter   float64
	readOnly     bool
	httpClient   *http.Client
	collector    *collector.Collector
	executor     *executor.Executor
	logOut       io.Writer
	nowFn        func() time.Time
}

// New initializes a starfort Agent from cfg and explicit readOnly flag.
func New(cfg *config.Config, readOnly bool, opts Options) (*Agent, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}

	caPool, err := loadCertPool(cfg.CACertPath)
	if err != nil {
		return nil, err
	}
	clientCert, err := tls.LoadX509KeyPair(cfg.ClientCertPath, cfg.ClientKeyPath)
	if err != nil {
		return nil, fmt.Errorf("starfort/agent: load client keypair: %w", err)
	}
	if clientCert.Leaf == nil && len(clientCert.Certificate) > 0 {
		leaf, err := x509.ParseCertificate(clientCert.Certificate[0])
		if err != nil {
			return nil, fmt.Errorf("starfort/agent: parse client leaf cert: %w", err)
		}
		clientCert.Leaf = leaf
	}
	if _, err := crypto.AuthorizeCertRole(clientCert.Leaf, crypto.RoleStarfort); err != nil {
		return nil, fmt.Errorf("starfort/agent: client certificate must carry %s: %w", crypto.RoleStarfort, err)
	}
	agentID := strings.TrimSpace(clientCert.Leaf.Subject.CommonName)
	if agentID == "" {
		return nil, errors.New("starfort/agent: client certificate CommonName (agent ID) is empty")
	}

	tlsCfg, err := crypto.BuildClientTLSConfig(caPool, clientCert, cfg.ServerName)
	if err != nil {
		return nil, fmt.Errorf("starfort/agent: build TLS 1.3 mTLS client config: %w", err)
	}

	adminPubBytes, err := os.ReadFile(cfg.AdminEd25519PubPath)
	if err != nil {
		return nil, fmt.Errorf("starfort/agent: read admin Ed25519 public key: %w", err)
	}
	adminPub, err := crypto.ParseEd25519PublicKeyPEM(adminPubBytes)
	if err != nil {
		return nil, fmt.Errorf("starfort/agent: parse admin Ed25519 public key: %w", err)
	}

	nowFn := opts.NowFn
	if nowFn == nil {
		nowFn = time.Now
	}

	coll := opts.Collector
	if coll == nil {
		coll = collector.New(collector.Options{NowFn: nowFn})
	}

	execEngine := opts.Executor
	if execEngine == nil {
		var execOpts []executor.Option
		execOpts = append(execOpts, executor.WithClock(nowFn))
		if cfg.NonceStatePath != "" {
			execOpts = append(execOpts, executor.WithNonceStateFile(cfg.NonceStatePath))
		}
		execEngine, err = executor.New(agentID, adminPub, readOnly, cfg.Allowlist, execOpts...)
		if err != nil {
			return nil, err
		}
	}

	logOut := opts.LogOut
	if logOut == nil {
		logOut = io.Discard
	}

	return &Agent{
		agentID:      agentID,
		serverURL:    cfg.ServerURL,
		pollInterval: cfg.PollInterval(),
		pollJitter:   cfg.PollJitter(),
		readOnly:     readOnly,
		httpClient: &http.Client{
			Timeout: 30 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig:     tlsCfg,
				ForceAttemptHTTP2:   true,
				MaxIdleConnsPerHost: 2,
			},
		},
		collector: coll,
		executor:  execEngine,
		logOut:    logOut,
		nowFn:     nowFn,
	}, nil
}

// AgentID returns the agent identity extracted from the mTLS client certificate CN.
func (a *Agent) AgentID() string {
	return a.agentID
}

// Run executes an initial PollOnce cycle immediately and then polls vauban-server
// on a jittered interval until ctx is cancelled.
func (a *Agent) Run(ctx context.Context) error {
	if err := a.PollOnce(ctx); err != nil {
		fmt.Fprintf(a.logOut, "starfort poll error: %v\n", err)
	}

	for {
		delay := ComputeJitteredInterval(a.pollInterval, a.pollJitter)
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil
		case <-timer.C:
			if err := a.PollOnce(ctx); err != nil {
				fmt.Fprintf(a.logOut, "starfort poll error: %v\n", err)
			}
		}
	}
}

// PollOnce performs one outbound pull/push cycle:
//  1. Collects local read-only HostInventory.
//  2. Sends POST /api/v1/starfort/heartbeat.
//  3. Pushes POST /api/v1/starfort/inventory.
//  4. Polls GET /api/v1/starfort/tasks, evaluates each task via Executor (which rejects
//     all tasks when --read-only=true), and reports execution receipts via POST /api/v1/starfort/tasks.
func (a *Agent) PollOnce(ctx context.Context) error {
	inv, err := a.collector.Collect(ctx, a.agentID)
	if err != nil {
		return fmt.Errorf("collect inventory: %w", err)
	}

	hbReq := protocol.HeartbeatRequest{
		Hostname: inv.Hostname,
		Version:  agentVersion,
		SentAt:   a.nowFn().UTC(),
	}
	var hbResp protocol.HeartbeatResponse
	if err := a.doJSON(ctx, http.MethodPost, "/api/v1/starfort/heartbeat", hbReq, &hbResp); err != nil {
		return fmt.Errorf("heartbeat: %w", err)
	}

	if err := a.doJSON(ctx, http.MethodPost, "/api/v1/starfort/inventory", inv, nil); err != nil {
		return fmt.Errorf("push inventory: %w", err)
	}

	var pollResp protocol.PollRemediationTasksResponse
	if err := a.doJSON(ctx, http.MethodGet, "/api/v1/starfort/tasks", nil, &pollResp); err != nil {
		return fmt.Errorf("poll tasks: %w", err)
	}

	for _, task := range pollResp.Tasks {
		res := a.executor.Execute(ctx, task)
		if err := a.doJSON(ctx, http.MethodPost, "/api/v1/starfort/tasks", res, nil); err != nil {
			return fmt.Errorf("report task %q result: %w", task.TaskID, err)
		}
	}
	return nil
}

// ComputeJitteredInterval returns a duration sampled uniformly from
// [base*(1-jitterFraction), base*(1+jitterFraction)] using crypto/rand.
func ComputeJitteredInterval(base time.Duration, jitterFraction float64) time.Duration {
	if base <= 0 {
		return config.DefaultPollInterval
	}
	if jitterFraction <= 0 {
		return base
	}
	if jitterFraction > 0.5 {
		jitterFraction = 0.5
	}

	var buf [8]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return base
	}
	// Map random uint64 to [-1.0, +1.0].
	unit := (float64(binary.LittleEndian.Uint64(buf[:])) / float64(^uint64(0)))*2.0 - 1.0
	multiplier := 1.0 + unit*jitterFraction
	jittered := time.Duration(float64(base) * multiplier)
	if jittered <= 0 {
		return base
	}
	return jittered
}

func (a *Agent) doJSON(ctx context.Context, method, path string, reqBody any, respDst any) error {
	var bodyReader io.Reader
	if reqBody != nil {
		raw, err := json.Marshal(reqBody)
		if err != nil {
			return fmt.Errorf("marshal request: %w", err)
		}
		bodyReader = bytes.NewReader(raw)
	}

	req, err := http.NewRequestWithContext(ctx, method, a.serverURL+path, bodyReader)
	if err != nil {
		return err
	}
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := a.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return fmt.Errorf("read response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("%s %s returned HTTP %d: %s", method, path, resp.StatusCode, strings.TrimSpace(string(respBytes)))
	}
	if respDst != nil && len(respBytes) > 0 {
		if err := json.Unmarshal(respBytes, respDst); err != nil {
			return fmt.Errorf("decode response: %w", err)
		}
	}
	return nil
}

func loadCertPool(path string) (*x509.CertPool, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("starfort/agent: read CA bundle %q: %w", path, err)
	}
	pool := x509.NewCertPool()
	var added int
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
			return nil, fmt.Errorf("starfort/agent: parse CA certificate in %q: %w", path, err)
		}
		pool.AddCert(cert)
		added++
	}
	if added == 0 {
		return nil, fmt.Errorf("starfort/agent: no CERTIFICATE PEM blocks found in %q", path)
	}
	return pool, nil
}
