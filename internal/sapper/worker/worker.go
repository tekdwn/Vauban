// Package worker implements sapper's outbound-only mTLS polling worker loop,
// pulling PerimeterAuditJobs from /api/v1/sapper/jobs, running locally scoped
// non-destructive audits with context timeouts, and submitting PerimeterAuditReports
// to /api/v1/sapper/reports.
package worker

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

	"github.com/tekdwn/Vauban/internal/sapper/auditor"
	"github.com/tekdwn/Vauban/internal/sapper/config"
	"github.com/tekdwn/Vauban/internal/sapper/guard"
	"github.com/tekdwn/Vauban/pkg/crypto"
	"github.com/tekdwn/Vauban/pkg/protocol"
)

// Options customizes a sapper Worker for testing or custom DNS/TLS injection.
type Options struct {
	Resolver   guard.DNSResolver
	TLSRootCAs *x509.CertPool
	Auditor    *auditor.Auditor
	LogOut     io.Writer
	NowFn      func() time.Time
}

// Worker polls vauban-server over TLS 1.3 mTLS and runs scoped perimeter audits.
type Worker struct {
	agentID      string
	serverURL    string
	jobTimeout   time.Duration
	pollInterval time.Duration
	pollJitter   float64
	httpClient   *http.Client
	auditor      *auditor.Auditor
	logOut       io.Writer
}

// New constructs a sapper Worker from cfg, verifying that the client certificate
// carries OU=role:sapper and initializing the local Scope & Ownership Guard.
func New(cfg *config.Config, opts Options) (*Worker, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}

	caPool, err := loadCertPool(cfg.CACertPath)
	if err != nil {
		return nil, err
	}
	clientCert, err := tls.LoadX509KeyPair(cfg.ClientCertPath, cfg.ClientKeyPath)
	if err != nil {
		return nil, fmt.Errorf("sapper/worker: load client keypair: %w", err)
	}
	if clientCert.Leaf == nil && len(clientCert.Certificate) > 0 {
		leaf, err := x509.ParseCertificate(clientCert.Certificate[0])
		if err != nil {
			return nil, fmt.Errorf("sapper/worker: parse client leaf cert: %w", err)
		}
		clientCert.Leaf = leaf
	}
	if _, err := crypto.AuthorizeCertRole(clientCert.Leaf, crypto.RoleSapper); err != nil {
		return nil, fmt.Errorf("sapper/worker: client certificate must carry %s: %w", crypto.RoleSapper, err)
	}
	agentID := strings.TrimSpace(clientCert.Leaf.Subject.CommonName)
	if agentID == "" {
		return nil, errors.New("sapper/worker: client certificate CommonName (agent ID) is empty")
	}

	tlsCfg, err := crypto.BuildClientTLSConfig(caPool, clientCert, cfg.ServerName)
	if err != nil {
		return nil, fmt.Errorf("sapper/worker: build TLS 1.3 mTLS client config: %w", err)
	}

	aud := opts.Auditor
	if aud == nil {
		scopeGuard, err := guard.New(guard.Options{
			AllowedTargets:       cfg.AllowedTargets,
			OwnershipTXTToken:    cfg.OwnershipTXTToken,
			AllowRawIPWithoutTXT: cfg.AllowRawIPWithoutTXT,
			Resolver:             opts.Resolver,
		})
		if err != nil {
			return nil, err
		}
		aud, err = auditor.New(auditor.Options{
			Guard:             scopeGuard,
			MaxConcurrency:    cfg.Concurrency(),
			RequestsPerSecond: cfg.RPS(),
			ProbeTimeout:      cfg.ProbeTimeout(),
			UserAgent:         cfg.EffectiveUserAgent(),
			TLSRootCAs:        opts.TLSRootCAs,
			NowFn:             opts.NowFn,
		})
		if err != nil {
			return nil, err
		}
	}

	logOut := opts.LogOut
	if logOut == nil {
		logOut = io.Discard
	}

	return &Worker{
		agentID:      agentID,
		serverURL:    cfg.ServerURL,
		jobTimeout:   cfg.JobTimeout(),
		pollInterval: cfg.PollInterval(),
		pollJitter:   cfg.PollJitter(),
		httpClient: &http.Client{
			Timeout: 30 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig:     tlsCfg,
				ForceAttemptHTTP2:   true,
				MaxIdleConnsPerHost: 2,
			},
		},
		auditor: aud,
		logOut:  logOut,
	}, nil
}

// AgentID returns the sapper identity extracted from the mTLS client certificate CN.
func (w *Worker) AgentID() string {
	return w.agentID
}

// Run executes an immediate PollOnce cycle and then loops on a jittered interval
// until ctx is cancelled.
func (w *Worker) Run(ctx context.Context) error {
	if err := w.PollOnce(ctx); err != nil {
		fmt.Fprintf(w.logOut, "sapper poll error: %v\n", err)
	}

	for {
		delay := computeJitteredInterval(w.pollInterval, w.pollJitter)
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil
		case <-timer.C:
			if err := w.PollOnce(ctx); err != nil {
				fmt.Fprintf(w.logOut, "sapper poll error: %v\n", err)
			}
		}
	}
}

// PollOnce polls /api/v1/sapper/jobs over mTLS, runs local Guard + non-destructive
// audits with per-job context timeouts, and pushes validated PerimeterAuditReports
// to /api/v1/sapper/reports.
//
// Jobs rejected by the local Scope & Ownership Guard are logged and dropped without
// opening any network connection to the target.
func (w *Worker) PollOnce(ctx context.Context) error {
	var jobsResp protocol.PollPerimeterJobsResponse
	if err := w.doJSON(ctx, http.MethodGet, "/api/v1/sapper/jobs", nil, &jobsResp); err != nil {
		return fmt.Errorf("poll jobs: %w", err)
	}

	var errs []error
	for _, job := range jobsResp.Jobs {
		jobCtx, cancel := context.WithTimeout(ctx, w.jobTimeout)
		report, err := w.auditor.AuditJob(jobCtx, w.agentID, job)
		cancel()
		if err != nil {
			fmt.Fprintf(w.logOut, "sapper refused/aborted job %s (target=%s): %v\n", job.JobID, job.TargetHost, err)
			errs = append(errs, fmt.Errorf("job %s: %w", job.JobID, err))
			continue
		}
		if err := w.doJSON(ctx, http.MethodPost, "/api/v1/sapper/reports", report, nil); err != nil {
			errs = append(errs, fmt.Errorf("submit report for job %s: %w", job.JobID, err))
		}
	}
	return errors.Join(errs...)
}

func (w *Worker) doJSON(ctx context.Context, method, path string, reqBody any, respDst any) error {
	var bodyReader io.Reader
	if reqBody != nil {
		raw, err := json.Marshal(reqBody)
		if err != nil {
			return fmt.Errorf("marshal request: %w", err)
		}
		bodyReader = bytes.NewReader(raw)
	}

	req, err := http.NewRequestWithContext(ctx, method, w.serverURL+path, bodyReader)
	if err != nil {
		return err
	}
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := w.httpClient.Do(req)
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

func computeJitteredInterval(base time.Duration, jitterFraction float64) time.Duration {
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
	unit := (float64(binary.LittleEndian.Uint64(buf[:])) / float64(^uint64(0)))*2.0 - 1.0
	d := time.Duration(float64(base) * (1.0 + unit*jitterFraction))
	if d <= 0 {
		return base
	}
	return d
}

func loadCertPool(path string) (*x509.CertPool, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("sapper/worker: read CA bundle %q: %w", path, err)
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
			return nil, fmt.Errorf("sapper/worker: parse CA cert in %q: %w", path, err)
		}
		pool.AddCert(cert)
		added++
	}
	if added == 0 {
		return nil, fmt.Errorf("sapper/worker: no CERTIFICATE PEM blocks in %q", path)
	}
	return pool, nil
}
