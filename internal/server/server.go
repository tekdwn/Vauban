// Package server implements Vauban's dual-listener HTTP control plane:
//  1. An agent-facing strict TLS 1.3 mTLS listener enforcing OrganizationalUnit role
//     isolation, certificate revocation checks, and per-agent rate limiting.
//  2. A separate local/VPN management listener requiring mandatory Bearer token auth,
//     Host/Origin/Content-Type validation against CSRF & DNS rebinding, and optional TLS 1.3.
package server

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/tekdwn/Vauban/internal/correlator"
	"github.com/tekdwn/Vauban/internal/store"
	"github.com/tekdwn/Vauban/pkg/crypto"
	"github.com/tekdwn/Vauban/pkg/protocol"
	"github.com/tekdwn/Vauban/web"
)

const (
	maxJSONBodyBytes    = 2 << 20 // 2 MiB request body ceiling
	MinAdminTokenLength = 16
	defaultAgentRPS     = 10.0
	defaultAgentBurst   = 25.0
)

var (
	// ErrMissingAdminToken is returned when attempting to start vauban-server without
	// a strong mandatory admin Bearer token.
	ErrMissingAdminToken = errors.New("server: AdminToken of at least 16 characters is required")
)

type contextKey int

const agentIdentityContextKey contextKey = iota

// AgentIdentity holds the verified X.509 client certificate identity extracted on every mTLS request.
type AgentIdentity struct {
	AgentID   string
	Role      crypto.CertRole
	SerialHex string
}

// AgentIdentityFromContext retrieves the authenticated AgentIdentity from ctx.
func AgentIdentityFromContext(ctx context.Context) (AgentIdentity, bool) {
	id, ok := ctx.Value(agentIdentityContextKey).(AgentIdentity)
	return id, ok
}

// Config configures a ControlPlane instance.
type Config struct {
	Store             *store.Store
	Correlator        *correlator.Engine
	AgentTLSConfig    *tls.Config
	AdminTLSConfig    *tls.Config          // Optional TLS 1.3 configuration for the admin listener
	AgentListenAddr   string               // e.g., "0.0.0.0:8443"
	AdminListenAddr   string               // e.g., "127.0.0.1:9444"
	AllowedAdminHosts []string             // Optional extra Host header names permitted on the admin listener
	AdminToken        string               // Mandatory Bearer token (>= 16 chars) required on /api/v1/admin/*
	ControlMode       protocol.ControlMode // Defaults to protocol.ControlModeOffline
	AdminEd25519Pub    ed25519.PublicKey
	AdminEd25519PubPEM []byte
	AdminEd25519Priv   ed25519.PrivateKey // Required in active mode; forbidden in offline mode
	CACertPEM          []byte             // Root CA certificate PEM distributed to enrolling agents
	IssuingCA          *crypto.InternalCA // Optional Intermediate Issuing CA for mTLS leaf renewal & enrollment
	RenewalLeafTTL     time.Duration
	PublicAgentURL     string        // Optional public https://host:port for mTLS agent traffic
	PublicEnrollURL    string        // Optional public http(s)://host:port for enrollment bootstrap endpoints
	AgentBinDir        string        // Directory serving pre-built starfort/sapper binaries (defaults to /usr/local/bin)
	K8sImage           string        // Container image referenced in generated Kubernetes DaemonSet YAML
	SchedulerInterval  time.Duration // Optional background audit schedule poll cadence (defaults to 15s)
	SSEKeepalive      time.Duration // Optional SSE keepalive comment cadence (defaults to 20s)
	AgentRateRPS      float64
	AgentRateBurst    float64
	NowFn             func() time.Time
}

// ControlPlane hosts the isolated mTLS agent router and local management router.
type ControlPlane struct {
	store             *store.Store
	correlator        *correlator.Engine
	agentTLS          *tls.Config
	adminTLS          *tls.Config
	agentAddr         string
	adminAddr         string
	allowedAdminHosts map[string]struct{}
	controlMode       protocol.ControlMode
	adminToken          string
	adminPub            ed25519.PublicKey
	adminPubPEM         []byte
	adminPriv           ed25519.PrivateKey
	caCertPEM           []byte
	caFingerprintSHA256 string
	issuingCA           *crypto.InternalCA
	renewalTTL          time.Duration
	publicAgentURL      string
	publicEnrollURL     string
	agentBinDir         string
	k8sImage            string
	schedulerInterval   time.Duration
	sseKeepalive      time.Duration
	nowFn             func() time.Time
	agentLimiter      *perAgentRateLimiter

	broker        *eventBroker
	webhookClient *http.Client
	webhookSem    chan struct{}

	shutdownOnce  sync.Once
	shutdownCh    chan struct{}
	schedulerOnce sync.Once
	bgMu          sync.Mutex
	bgClosed      bool
	bgCtx         context.Context
	bgCancel      context.CancelFunc
	bgWG          sync.WaitGroup

	agentHTTP *http.Server
	adminHTTP *http.Server
}

// New constructs a ControlPlane from cfg, enforcing mandatory admin authentication.
func New(cfg Config) (*ControlPlane, error) {
	if cfg.Store == nil {
		return nil, errors.New("server: Store is required")
	}
	trimmedToken := strings.TrimSpace(cfg.AdminToken)
	if len(trimmedToken) < MinAdminTokenLength {
		return nil, ErrMissingAdminToken
	}

	mode := cfg.ControlMode
	if mode == "" {
		mode = protocol.ControlModeOffline
	}
	if !mode.IsValid() {
		return nil, fmt.Errorf("server: unsupported ControlMode %q (expected %q or %q)", mode, protocol.ControlModeOffline, protocol.ControlModeActive)
	}

	var adminPub ed25519.PublicKey
	var adminPriv ed25519.PrivateKey
	switch mode {
	case protocol.ControlModeOffline:
		if len(cfg.AdminEd25519Priv) > 0 {
			return nil, errors.New("server: offline mode must not load AdminEd25519Priv")
		}
		adminPub = slices.Clone(cfg.AdminEd25519Pub)
	case protocol.ControlModeActive:
		if len(cfg.AdminEd25519Priv) != ed25519.PrivateKeySize {
			return nil, errors.New("server: active mode requires a valid 64-byte AdminEd25519Priv")
		}
		adminPriv = slices.Clone(cfg.AdminEd25519Priv)
		derivedPub, ok := adminPriv.Public().(ed25519.PublicKey)
		if !ok || len(derivedPub) != ed25519.PublicKeySize {
			return nil, errors.New("server: failed to derive Ed25519 public key from AdminEd25519Priv")
		}
		if len(cfg.AdminEd25519Pub) > 0 {
			if !derivedPub.Equal(cfg.AdminEd25519Pub) {
				return nil, errors.New("server: AdminEd25519Pub does not match AdminEd25519Priv")
			}
			adminPub = slices.Clone(cfg.AdminEd25519Pub)
		} else {
			adminPub = slices.Clone(derivedPub)
		}
	}

	var adminPubPEM []byte
	if len(cfg.AdminEd25519PubPEM) > 0 {
		parsedPub, err := crypto.ParseEd25519PublicKeyPEM(cfg.AdminEd25519PubPEM)
		if err != nil {
			return nil, fmt.Errorf("server: parse AdminEd25519PubPEM: %w", err)
		}
		if len(adminPub) > 0 && !adminPub.Equal(parsedPub) {
			return nil, errors.New("server: AdminEd25519PubPEM does not match configured AdminEd25519Pub")
		}
		if len(adminPub) == 0 {
			adminPub = slices.Clone(parsedPub)
		}
		adminPubPEM = slices.Clone(cfg.AdminEd25519PubPEM)
	} else if len(adminPub) == ed25519.PublicKeySize {
		encodedPub, err := crypto.EncodeEd25519PublicKeyPEM(adminPub)
		if err == nil {
			adminPubPEM = encodedPub
		}
	}

	var caCertPEM []byte
	var caFingerprintSHA256 string
	if len(cfg.CACertPEM) > 0 {
		fp, err := computeCACertFingerprintSHA256(cfg.CACertPEM)
		if err != nil {
			return nil, err
		}
		caCertPEM = slices.Clone(cfg.CACertPEM)
		caFingerprintSHA256 = fp
	} else if cfg.IssuingCA != nil && cfg.IssuingCA.Certificate() != nil {
		caCertPEM = cfg.IssuingCA.CertPEM()
		sum := sha256.Sum256(cfg.IssuingCA.Certificate().Raw)
		caFingerprintSHA256 = hex.EncodeToString(sum[:])
	}

	publicAgentURL, err := validateOptionalPublicURL(cfg.PublicAgentURL, true)
	if err != nil {
		return nil, fmt.Errorf("server: invalid PublicAgentURL: %w", err)
	}
	publicEnrollURL, err := validateOptionalPublicURL(cfg.PublicEnrollURL, false)
	if err != nil {
		return nil, fmt.Errorf("server: invalid PublicEnrollURL: %w", err)
	}

	agentBinDir := strings.TrimSpace(cfg.AgentBinDir)
	if agentBinDir == "" {
		agentBinDir = defaultAgentBinDir
	}
	k8sImage := strings.TrimSpace(cfg.K8sImage)
	if k8sImage == "" {
		k8sImage = defaultK8sImage
	}
	if protocol.ContainsShellMetacharacters(k8sImage) {
		return nil, errors.New("server: K8sImage contains forbidden control or shell metacharacters")
	}

	corr := cfg.Correlator
	if corr == nil {
		corr = correlator.New(cfg.Store, cfg.NowFn)
	}
	nowFn := cfg.NowFn
	if nowFn == nil {
		nowFn = time.Now
	}

	rps := cfg.AgentRateRPS
	if rps <= 0 {
		rps = defaultAgentRPS
	}
	burst := cfg.AgentRateBurst
	if burst <= 0 {
		burst = defaultAgentBurst
	}

	allowedHosts := map[string]struct{}{
		"localhost": {},
		"127.0.0.1": {},
		"::1":       {},
	}
	if cfg.AdminListenAddr != "" {
		if h, _, err := net.SplitHostPort(cfg.AdminListenAddr); err == nil {
			h = strings.Trim(strings.ToLower(strings.TrimSpace(h)), "[]")
			if h != "" && h != "0.0.0.0" && h != "::" {
				allowedHosts[h] = struct{}{}
			}
		}
	}
	for _, h := range cfg.AllowedAdminHosts {
		norm := strings.Trim(strings.ToLower(strings.TrimSpace(h)), "[]")
		if norm != "" {
			allowedHosts[norm] = struct{}{}
		}
	}
	if publicEnrollURL != "" {
		if u, err := url.Parse(publicEnrollURL); err == nil {
			if norm := extractHostname(u.Host); norm != "" {
				allowedHosts[norm] = struct{}{}
			}
		}
	}

	renewalTTL := cfg.RenewalLeafTTL
	if renewalTTL <= 0 {
		renewalTTL = crypto.DefaultLeafValidity
	}
	schedInterval := cfg.SchedulerInterval
	if schedInterval <= 0 {
		schedInterval = defaultSchedulerInterval
	}
	sseKeepalive := cfg.SSEKeepalive
	if sseKeepalive <= 0 {
		sseKeepalive = defaultSSEKeepaliveInterval
	}
	bgCtx, bgCancel := context.WithCancel(context.Background())

	cp := &ControlPlane{
		store:             cfg.Store,
		correlator:        corr,
		agentTLS:          cfg.AgentTLSConfig,
		adminTLS:          cfg.AdminTLSConfig,
		agentAddr:         cfg.AgentListenAddr,
		adminAddr:         cfg.AdminListenAddr,
		allowedAdminHosts: allowedHosts,
		controlMode:       mode,
		adminToken:          trimmedToken,
		adminPub:            adminPub,
		adminPubPEM:         adminPubPEM,
		adminPriv:           adminPriv,
		caCertPEM:           caCertPEM,
		caFingerprintSHA256: caFingerprintSHA256,
		issuingCA:           cfg.IssuingCA,
		renewalTTL:          renewalTTL,
		publicAgentURL:      publicAgentURL,
		publicEnrollURL:     publicEnrollURL,
		agentBinDir:         agentBinDir,
		k8sImage:            k8sImage,
		schedulerInterval:   schedInterval,
		sseKeepalive:      sseKeepalive,
		nowFn:             nowFn,
		agentLimiter:      newPerAgentRateLimiter(rps, burst),
		broker:            newEventBroker(),
		webhookClient: &http.Client{
			Timeout: webhookHTTPTimeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		webhookSem:        make(chan struct{}, maxConcurrentWebhooks),
		shutdownCh:        make(chan struct{}),
		bgCtx:             bgCtx,
		bgCancel:          bgCancel,
	}

	cp.agentHTTP = &http.Server{
		Addr:              cfg.AgentListenAddr,
		Handler:           cp.AgentHandler(),
		TLSConfig:         cfg.AgentTLSConfig,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	cp.adminHTTP = &http.Server{
		Addr:              cfg.AdminListenAddr,
		Handler:           cp.AdminHandler(),
		TLSConfig:         cfg.AdminTLSConfig,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	return cp, nil
}

// Start binds both the mTLS agent listener and the separate local/VPN admin management
// listener (optionally wrapped in TLS 1.3) and serves until ctx is cancelled.
func (cp *ControlPlane) Start(ctx context.Context) error {
	if cp.agentTLS == nil {
		return errors.New("server: AgentTLSConfig is required to start mTLS listener")
	}
	if cp.agentAddr == "" || cp.adminAddr == "" {
		return errors.New("server: AgentListenAddr and AdminListenAddr are required")
	}

	agentRawLn, err := net.Listen("tcp", cp.agentAddr)
	if err != nil {
		return fmt.Errorf("server: listen agent mTLS %q: %w", cp.agentAddr, err)
	}
	agentLn := tls.NewListener(agentRawLn, cp.agentTLS)

	adminRawLn, err := net.Listen("tcp", cp.adminAddr)
	if err != nil {
		_ = agentLn.Close()
		return fmt.Errorf("server: listen admin %q: %w", cp.adminAddr, err)
	}
	var adminLn net.Listener = adminRawLn
	if cp.adminTLS != nil {
		adminLn = tls.NewListener(adminRawLn, cp.adminTLS)
	}

	return cp.ServeListeners(ctx, agentLn, adminLn)
}

// ServeListeners runs the agent HTTP server on agentLn, the admin HTTP server on adminLn,
// and the background recurring audit scheduler until ctx is cancelled.
func (cp *ControlPlane) ServeListeners(ctx context.Context, agentLn, adminLn net.Listener) error {
	cp.startScheduler(ctx)

	errCh := make(chan error, 2)

	go func() {
		if err := cp.agentHTTP.Serve(agentLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- fmt.Errorf("agent mTLS server: %w", err)
		}
	}()
	go func() {
		if err := cp.adminHTTP.Serve(adminLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- fmt.Errorf("admin server: %w", err)
		}
	}()

	select {
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = cp.Shutdown(shutCtx)
		return nil
	case err := <-errCh:
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = cp.Shutdown(shutCtx)
		return err
	}
}

// Shutdown gracefully stops both listeners, closes SSE streams, stops the background
// scheduler, and waits for any in-flight background webhook deliveries.
func (cp *ControlPlane) Shutdown(ctx context.Context) error {
	cp.shutdownOnce.Do(func() {
		close(cp.shutdownCh)
	})

	errA := cp.agentHTTP.Shutdown(ctx)
	errB := cp.adminHTTP.Shutdown(ctx)

	cp.bgMu.Lock()
	cp.bgClosed = true
	cp.bgMu.Unlock()

	waitCh := make(chan struct{})
	go func() {
		cp.bgWG.Wait()
		close(waitCh)
	}()

	select {
	case <-waitCh:
		cp.bgCancel()
	case <-ctx.Done():
		cp.bgCancel()
		<-waitCh
	}

	return errors.Join(errA, errB)
}

func (cp *ControlPlane) spawnBackground(fn func(context.Context)) {
	cp.bgMu.Lock()
	if cp.bgClosed {
		cp.bgMu.Unlock()
		return
	}
	cp.bgWG.Add(1)
	bgCtx := cp.bgCtx
	cp.bgMu.Unlock()

	go func() {
		defer cp.bgWG.Done()
		fn(bgCtx)
	}()
}

// AgentHandler returns the HTTP handler mounted on the strict mTLS agent listener.
func (cp *ControlPlane) AgentHandler() http.Handler {
	mux := http.NewServeMux()

	// starfort internal agent endpoints
	mux.HandleFunc("POST /api/v1/starfort/heartbeat", cp.handleStarfortHeartbeat)
	mux.HandleFunc("POST /api/v1/starfort/inventory", cp.handleStarfortInventory)
	mux.HandleFunc("GET /api/v1/starfort/tasks", cp.handleStarfortPollTasks)
	mux.HandleFunc("POST /api/v1/starfort/tasks", cp.handleStarfortCompleteTask)
	mux.HandleFunc("POST /api/v1/starfort/renew", cp.handleAgentRenewCertificate)

	// sapper external perimeter auditor endpoints
	mux.HandleFunc("GET /api/v1/sapper/jobs", cp.handleSapperPollJobs)
	mux.HandleFunc("POST /api/v1/sapper/reports", cp.handleSapperSubmitReport)
	mux.HandleFunc("POST /api/v1/sapper/renew", cp.handleAgentRenewCertificate)

	return cp.agentRoleMiddleware(mux)
}

// AdminHandler returns the HTTP handler mounted on the separate local/VPN management listener,
// serving /api/v1/admin/* and the embedded web/ static dashboard.
func (cp *ControlPlane) AdminHandler() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /api/v1/admin/status", cp.handleAdminStatus)
	mux.HandleFunc("GET /api/v1/admin/events", cp.handleAdminEvents)
	mux.HandleFunc("GET /api/v1/admin/agents", cp.handleAdminListAgents)
	mux.HandleFunc("GET /api/v1/admin/inventories", cp.handleAdminListInventories)
	mux.HandleFunc("GET /api/v1/admin/policies", cp.handleAdminListPolicies)
	mux.HandleFunc("PUT /api/v1/admin/policies", cp.handleAdminUpsertPolicy)
	mux.HandleFunc("POST /api/v1/admin/policies", cp.handleAdminUpsertPolicy)
	mux.HandleFunc("GET /api/v1/admin/jobs", cp.handleAdminListJobs)
	mux.HandleFunc("POST /api/v1/admin/jobs", cp.handleAdminEnqueueJob)
	mux.HandleFunc("GET /api/v1/admin/reports", cp.handleAdminListReports)
	mux.HandleFunc("GET /api/v1/admin/reports/history", cp.handleAdminListReportHistory)
	mux.HandleFunc("GET /api/v1/admin/findings", cp.handleAdminListFindings)
	mux.HandleFunc("GET /api/v1/admin/tasks", cp.handleAdminListTasks)
	mux.HandleFunc("POST /api/v1/admin/tasks", cp.handleAdminEnqueueTask)
	mux.HandleFunc("POST /api/v1/admin/remediations/dispatch", cp.handleAdminDispatchRemediation)
	mux.HandleFunc("GET /api/v1/admin/revocations", cp.handleAdminListRevocations)
	mux.HandleFunc("POST /api/v1/admin/revocations", cp.handleAdminRevokeCertificate)

	mux.HandleFunc("GET /api/v1/admin/schedules", cp.handleAdminListSchedules)
	mux.HandleFunc("POST /api/v1/admin/schedules", cp.handleAdminCreateSchedule)
	mux.HandleFunc("PUT /api/v1/admin/schedules/{id}", cp.handleAdminUpdateSchedule)
	mux.HandleFunc("DELETE /api/v1/admin/schedules/{id}", cp.handleAdminDeleteSchedule)

	mux.HandleFunc("GET /api/v1/admin/webhooks", cp.handleAdminListWebhooks)
	mux.HandleFunc("POST /api/v1/admin/webhooks", cp.handleAdminCreateWebhook)
	mux.HandleFunc("DELETE /api/v1/admin/webhooks/{id}", cp.handleAdminDeleteWebhook)
	mux.HandleFunc("POST /api/v1/admin/webhooks/{id}/test", cp.handleAdminTestWebhook)

	mux.HandleFunc("GET /api/v1/admin/campaigns", cp.handleAdminListCampaigns)
	mux.HandleFunc("POST /api/v1/admin/campaigns", cp.handleAdminCreateCampaign)
	mux.HandleFunc("GET /api/v1/admin/campaigns/{id}/report", cp.handleAdminCampaignReport)

	mux.HandleFunc("GET /api/v1/admin/enroll/tokens", cp.handleAdminListEnrollTokens)
	mux.HandleFunc("POST /api/v1/admin/enroll/tokens", cp.handleAdminCreateEnrollToken)
	mux.HandleFunc("DELETE /api/v1/admin/enroll/tokens/{id}", cp.handleAdminDeleteEnrollToken)

	staticSub, err := fs.Sub(web.StaticFS, "static")
	if err == nil {
		mux.Handle("/", http.FileServerFS(staticSub))
	}

	enrollMux := http.NewServeMux()
	enrollMux.HandleFunc("GET /api/v1/enroll/script", cp.handleEnrollScript)
	enrollMux.HandleFunc("GET /api/v1/enroll/binary/{role}", cp.handleEnrollBinary)
	enrollMux.HandleFunc("GET /api/v1/enroll/k8s.yaml", cp.handleEnrollK8sYAML)
	enrollMux.HandleFunc("POST /api/v1/enroll/csr", cp.handleEnrollCSR)
	enrollMux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		writeJSONError(w, http.StatusNotFound, "enrollment endpoint not found")
	})

	adminProtected := cp.adminAuthMiddleware(mux)
	enrollProtected := cp.enrollBootstrapMiddleware(enrollMux)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if isEnrollBootstrapRequest(r) {
			enrollProtected.ServeHTTP(w, r)
			return
		}
		adminProtected.ServeHTTP(w, r)
	})
}

func (cp *ControlPlane) agentRoleMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		role, err := crypto.ExtractClientRoleFromTLS(r.TLS)
		if err != nil {
			writeJSONError(w, http.StatusForbidden, "mTLS client certificate role rejected")
			return
		}
		leaf := r.TLS.PeerCertificates[0]
		agentID := strings.TrimSpace(leaf.Subject.CommonName)
		if !protocol.IsValidIdentifier(agentID) {
			writeJSONError(w, http.StatusForbidden, "invalid client certificate CommonName")
			return
		}

		serialHex := crypto.CertificateSerialHex(leaf)
		revoked, err := cp.store.IsCertificateRevoked(r.Context(), serialHex)
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, "certificate revocation check failed")
			return
		}
		if revoked {
			writeJSONError(w, http.StatusForbidden, "client certificate has been revoked")
			return
		}

		if !cp.agentLimiter.Allow(agentID, cp.nowFn()) {
			writeJSONError(w, http.StatusTooManyRequests, "rate limit exceeded")
			return
		}

		path := r.URL.Path
		switch {
		case path == "/api/v1/starfort" || strings.HasPrefix(path, "/api/v1/starfort/"):
			if role != crypto.RoleStarfort {
				writeJSONError(w, http.StatusForbidden, "forbidden: endpoint requires role:starfort certificate")
				return
			}
		case path == "/api/v1/sapper" || strings.HasPrefix(path, "/api/v1/sapper/"):
			if role != crypto.RoleSapper {
				writeJSONError(w, http.StatusForbidden, "forbidden: endpoint requires role:sapper certificate")
				return
			}
		default:
			writeJSONError(w, http.StatusForbidden, "forbidden: route not accessible with agent client certificate")
			return
		}

		ctx := context.WithValue(r.Context(), agentIdentityContextKey, AgentIdentity{
			AgentID:   agentID,
			Role:      role,
			SerialHex: serialHex,
		})
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func (cp *ControlPlane) adminAuthMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")

		// 1. Invariant 2: Administrative and dashboard routes cannot be accessed with agent certificates.
		if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
			writeJSONError(w, http.StatusForbidden, "forbidden: agent client certificates cannot access admin listener")
			return
		}

		// 2. Host header validation defeats DNS rebinding attacks against 127.0.0.1 / VPN listeners.
		reqHost := extractHostname(r.Host)
		if !cp.isAllowedAdminHost(reqHost) {
			writeJSONError(w, http.StatusForbidden, "forbidden: unrecognized Host header")
			return
		}

		// 3. Origin & Fetch Metadata checks defeat cross-origin browser CSRF requests.
		if strings.EqualFold(r.Header.Get("Sec-Fetch-Site"), "cross-site") {
			writeJSONError(w, http.StatusForbidden, "forbidden: cross-site request blocked")
			return
		}
		if originHdr := strings.TrimSpace(r.Header.Get("Origin")); originHdr != "" {
			u, err := url.Parse(originHdr)
			if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
				writeJSONError(w, http.StatusForbidden, "forbidden: invalid Origin header")
				return
			}
			originHost := extractHostname(u.Host)
			if !strings.EqualFold(originHost, reqHost) || !cp.isAllowedAdminHost(originHost) {
				writeJSONError(w, http.StatusForbidden, "forbidden: cross-origin request blocked")
				return
			}
		}

		// 4. Mandatory constant-time Bearer token check on all /api/v1/admin/* routes.
		if r.URL.Path == "/api/v1/admin" || strings.HasPrefix(r.URL.Path, "/api/v1/admin/") {
			const prefix = "Bearer "
			hdr := r.Header.Get("Authorization")
			if !strings.HasPrefix(hdr, prefix) {
				writeJSONError(w, http.StatusUnauthorized, "missing bearer token")
				return
			}
			got := strings.TrimPrefix(hdr, prefix)
			if subtle.ConstantTimeCompare([]byte(got), []byte(cp.adminToken)) != 1 {
				writeJSONError(w, http.StatusForbidden, "invalid bearer token")
				return
			}
		}

		next.ServeHTTP(w, r)
	})
}

func (cp *ControlPlane) isAllowedAdminHost(host string) bool {
	if host == "" {
		return false
	}
	_, ok := cp.allowedAdminHosts[strings.ToLower(host)]
	return ok
}

func extractHostname(hostPort string) string {
	raw := strings.TrimSpace(hostPort)
	if raw == "" {
		return ""
	}
	if h, _, err := net.SplitHostPort(raw); err == nil {
		return strings.Trim(strings.ToLower(h), "[]")
	}
	return strings.Trim(strings.ToLower(raw), "[]")
}

// --- Starfort mTLS Handlers ---

func (cp *ControlPlane) handleStarfortHeartbeat(w http.ResponseWriter, r *http.Request) {
	id, _ := AgentIdentityFromContext(r.Context())
	var req protocol.HeartbeatRequest
	if r.ContentLength != 0 {
		code, err := decodeJSON(w, r, &req)
		if err != nil {
			writeJSONError(w, code, err.Error())
			return
		}
		if err := req.Validate(); err != nil {
			writeJSONError(w, http.StatusBadRequest, "invalid heartbeat payload")
			return
		}
	}

	now := cp.nowFn().UTC()
	if err := cp.store.UpsertAgent(r.Context(), id.AgentID, string(id.Role), req.Hostname, req.Version, now); err != nil {
		if errors.Is(err, store.ErrAgentRoleConflict) {
			writeJSONError(w, http.StatusForbidden, "agent role conflict")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, "internal server error")
		return
	}

	pending, err := cp.store.CountPendingRemediationTasks(r.Context(), id.AgentID)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "internal server error")
		return
	}

	cp.publishEvent(protocol.ControlPlaneEvent{
		Type:      EventHeartbeat,
		Timestamp: now,
		AgentID:   id.AgentID,
		Detail:    req.Hostname,
	})

	writeJSON(w, http.StatusOK, protocol.HeartbeatResponse{
		AgentID:      id.AgentID,
		Role:         string(id.Role),
		ServerTime:   now,
		PendingTasks: pending,
	})
}

func (cp *ControlPlane) handleStarfortInventory(w http.ResponseWriter, r *http.Request) {
	id, _ := AgentIdentityFromContext(r.Context())
	var inv protocol.HostInventory
	if code, err := decodeJSON(w, r, &inv); err != nil {
		writeJSONError(w, code, err.Error())
		return
	}
	if inv.AgentID == "" {
		inv.AgentID = id.AgentID
	} else if inv.AgentID != id.AgentID {
		writeJSONError(w, http.StatusForbidden, "inventory agent_id does not match client certificate CN")
		return
	}
	if err := inv.Validate(); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid host inventory payload")
		return
	}

	now := cp.nowFn().UTC()
	if err := cp.store.UpsertAgent(r.Context(), id.AgentID, string(id.Role), inv.Hostname, "", now); err != nil {
		if errors.Is(err, store.ErrAgentRoleConflict) {
			writeJSONError(w, http.StatusForbidden, "agent role conflict")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, "internal server error")
		return
	}
	if err := cp.store.SaveHostInventory(r.Context(), inv); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "internal server error")
		return
	}

	delta, err := cp.correlator.CorrelateAllWithDelta(r.Context())
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "internal server error")
		return
	}

	cp.publishEvent(protocol.ControlPlaneEvent{
		Type:      EventInventoryUpdated,
		Timestamp: now,
		AgentID:   id.AgentID,
		Detail:    inv.Hostname,
	})
	cp.emitCorrelationTransitions(delta, now)

	writeJSON(w, http.StatusOK, map[string]any{
		"status":        "accepted",
		"agent_id":      id.AgentID,
		"open_findings": len(delta.OpenFindings),
	})
}

func (cp *ControlPlane) handleStarfortPollTasks(w http.ResponseWriter, r *http.Request) {
	id, _ := AgentIdentityFromContext(r.Context())
	now := cp.nowFn().UTC()
	if err := cp.store.UpsertAgent(r.Context(), id.AgentID, string(id.Role), "", "", now); err != nil {
		if errors.Is(err, store.ErrAgentRoleConflict) {
			writeJSONError(w, http.StatusForbidden, "agent role conflict")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, "internal server error")
		return
	}

	tasks, err := cp.store.ClaimRemediationTasks(r.Context(), id.AgentID, 10, now)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "internal server error")
		return
	}
	if tasks == nil {
		tasks = []protocol.SignedRemediationTask{}
	}
	writeJSON(w, http.StatusOK, protocol.PollRemediationTasksResponse{Tasks: tasks})
}

func (cp *ControlPlane) handleStarfortCompleteTask(w http.ResponseWriter, r *http.Request) {
	id, _ := AgentIdentityFromContext(r.Context())
	var res protocol.RemediationTaskResult
	if code, err := decodeJSON(w, r, &res); err != nil {
		writeJSONError(w, code, err.Error())
		return
	}
	if res.AgentID == "" {
		res.AgentID = id.AgentID
	} else if res.AgentID != id.AgentID {
		writeJSONError(w, http.StatusForbidden, "result agent_id does not match client certificate CN")
		return
	}
	if res.CompletedAt.IsZero() {
		res.CompletedAt = cp.nowFn().UTC()
	}
	if err := res.Validate(); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid task result payload")
		return
	}

	task, err := cp.store.CompleteRemediationTask(r.Context(), res)
	if err != nil {
		switch {
		case errors.Is(err, store.ErrNotFound):
			writeJSONError(w, http.StatusNotFound, "unknown remediation task")
		case errors.Is(err, store.ErrTaskOwnership):
			writeJSONError(w, http.StatusForbidden, "task ownership mismatch")
		case errors.Is(err, store.ErrTaskAlreadyCompleted), errors.Is(err, store.ErrInvalidTaskState):
			writeJSONError(w, http.StatusConflict, "remediation task is not in dispatched state")
		default:
			writeJSONError(w, http.StatusInternalServerError, "internal server error")
		}
		return
	}

	verificationJobs, err := cp.correlator.OnRemediationCompleted(r.Context(), *task, res)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "internal server error")
		return
	}

	now := cp.nowFn().UTC()
	cp.publishEvent(protocol.ControlPlaneEvent{
		Type:      EventTaskCompleted,
		Timestamp: now,
		AgentID:   res.AgentID,
		TaskID:    res.TaskID,
		Detail:    string(res.Status),
	})
	cp.dispatchRemediationWebhook(*task, res, now)
	for _, vj := range verificationJobs {
		cp.publishEvent(protocol.ControlPlaneEvent{
			Type:       EventJobEnqueued,
			Timestamp:  now,
			AgentID:    res.AgentID,
			TargetHost: vj.TargetHost,
			TaskID:     res.TaskID,
			JobID:      vj.JobID,
			Detail:     "verification",
		})
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"status":                     "recorded",
		"task_id":                    res.TaskID,
		"verification_jobs_enqueued": len(verificationJobs),
	})
}

func (cp *ControlPlane) handleAgentRenewCertificate(w http.ResponseWriter, r *http.Request) {
	if cp.issuingCA == nil {
		writeJSONError(w, http.StatusNotImplemented, "certificate renewal CA is not enabled on this server")
		return
	}
	id, _ := AgentIdentityFromContext(r.Context())
	var req protocol.CertRenewalRequest
	if code, err := decodeJSON(w, r, &req); err != nil {
		writeJSONError(w, code, err.Error())
		return
	}
	if len(req.CSRPEM) == 0 || len(req.CSRPEM) > 16384 {
		writeJSONError(w, http.StatusBadRequest, "invalid CSR payload")
		return
	}

	certChainPEM, leaf, err := cp.issuingCA.RenewClientCSR([]byte(req.CSRPEM), id.AgentID, id.Role, cp.renewalTTL)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "CSR validation failed")
		return
	}

	writeJSON(w, http.StatusOK, protocol.CertRenewalResponse{
		CertificatePEM: string(certChainPEM),
		SerialHex:      crypto.CertificateSerialHex(leaf),
		ExpiresAt:      leaf.NotAfter.UTC(),
	})
}

// --- Sapper mTLS Handlers ---

func (cp *ControlPlane) handleSapperPollJobs(w http.ResponseWriter, r *http.Request) {
	id, _ := AgentIdentityFromContext(r.Context())
	now := cp.nowFn().UTC()
	if err := cp.store.UpsertAgent(r.Context(), id.AgentID, string(id.Role), "", "", now); err != nil {
		if errors.Is(err, store.ErrAgentRoleConflict) {
			writeJSONError(w, http.StatusForbidden, "agent role conflict")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, "internal server error")
		return
	}

	jobs, err := cp.store.ClaimPerimeterJobs(r.Context(), id.AgentID, store.MaxActiveLeasesPerSapper, now)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "internal server error")
		return
	}
	if jobs == nil {
		jobs = []protocol.PerimeterAuditJob{}
	}
	writeJSON(w, http.StatusOK, protocol.PollPerimeterJobsResponse{Jobs: jobs})
}

func (cp *ControlPlane) handleSapperSubmitReport(w http.ResponseWriter, r *http.Request) {
	id, _ := AgentIdentityFromContext(r.Context())
	var rep protocol.PerimeterAuditReport
	if code, err := decodeJSON(w, r, &rep); err != nil {
		writeJSONError(w, code, err.Error())
		return
	}
	if rep.AgentID == "" {
		rep.AgentID = id.AgentID
	} else if rep.AgentID != id.AgentID {
		writeJSONError(w, http.StatusForbidden, "report agent_id does not match client certificate CN")
		return
	}
	if err := rep.Validate(); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid perimeter report payload")
		return
	}

	now := cp.nowFn().UTC()
	if err := cp.store.UpsertAgent(r.Context(), id.AgentID, string(id.Role), "", "", now); err != nil {
		if errors.Is(err, store.ErrAgentRoleConflict) {
			writeJSONError(w, http.StatusForbidden, "agent role conflict")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, "internal server error")
		return
	}

	if err := cp.store.SavePerimeterReport(r.Context(), rep, now); err != nil {
		switch {
		case errors.Is(err, store.ErrNotFound):
			writeJSONError(w, http.StatusNotFound, "unknown perimeter job")
		case errors.Is(err, store.ErrJobLeaseMismatch), errors.Is(err, store.ErrJobTargetMismatch):
			writeJSONError(w, http.StatusForbidden, "report does not match leased perimeter job")
		case errors.Is(err, store.ErrJobAlreadyCompleted), errors.Is(err, store.ErrInvalidJobState):
			writeJSONError(w, http.StatusConflict, "perimeter job is not in an active leased state")
		default:
			writeJSONError(w, http.StatusInternalServerError, "internal server error")
		}
		return
	}

	rep.AuditedAt = now
	cp.publishEvent(protocol.ControlPlaneEvent{
		Type:       EventReportReceived,
		Timestamp:  now,
		AgentID:    id.AgentID,
		TargetHost: rep.TargetHost,
		JobID:      rep.JobID,
	})

	delta, err := cp.correlator.CorrelateReport(r.Context(), rep)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "internal server error")
		return
	}
	cp.emitCorrelationTransitions(delta, now)

	if err := cp.evaluateRunningCampaignsForReport(r.Context(), rep, delta.OpenFindings, now); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "internal server error")
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"status":        "accepted",
		"job_id":        rep.JobID,
		"open_findings": len(delta.OpenFindings),
	})
}

// --- Admin Local/VPN Management Handlers ---

func (cp *ControlPlane) handleAdminStatus(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, protocol.ServerStatusResponse{
		ControlMode:             cp.controlMode,
		CanDispatchRemediations: cp.controlMode == protocol.ControlModeActive && len(cp.adminPriv) == ed25519.PrivateKeySize,
	})
}

func (cp *ControlPlane) handleAdminDispatchRemediation(w http.ResponseWriter, r *http.Request) {
	if cp.controlMode != protocol.ControlModeActive || len(cp.adminPriv) != ed25519.PrivateKeySize {
		writeJSONError(w, http.StatusForbidden, "server is running in offline signing mode; sign tasks locally with vauban-ctl")
		return
	}

	var req protocol.DispatchRemediationRequest
	if code, err := decodeJSON(w, r, &req); err != nil {
		writeJSONError(w, code, err.Error())
		return
	}
	if err := req.Validate(); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	ttl := 5 * time.Minute
	if req.TTLSeconds != 0 {
		ttl = time.Duration(req.TTLSeconds) * time.Second
	}

	taskID, err := generateDispatchedTaskID()
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to generate task ID")
		return
	}
	nonce, err := crypto.GenerateNonce()
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to generate replay nonce")
		return
	}

	now := cp.nowFn().UTC()
	task := protocol.SignedRemediationTask{
		TaskID:        taskID,
		TargetAgentID: req.TargetAgentID,
		Nonce:         nonce,
		Action:        req.Action,
		Parameters:    req.Parameters,
		IssuedAt:      now,
		ExpiresAt:     now.Add(ttl),
	}
	if err := crypto.SignRemediationTask(cp.adminPriv, &task); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to sign remediation task")
		return
	}

	verifier, err := crypto.NewRemediationVerifier(cp.adminPub, crypto.WithClock(cp.nowFn))
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "verifier init failed")
		return
	}
	if err := verifier.Verify(&task); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "dispatched task signature self-check failed")
		return
	}

	if err := cp.store.EnqueueRemediationTask(r.Context(), task); err != nil {
		if errors.Is(err, store.ErrDuplicateID) {
			writeJSONError(w, http.StatusConflict, err.Error())
			return
		}
		writeJSONError(w, http.StatusInternalServerError, "failed to enqueue remediation task")
		return
	}

	cp.publishEvent(protocol.ControlPlaneEvent{
		Type:      EventTaskDispatched,
		Timestamp: now,
		AgentID:   task.TargetAgentID,
		TaskID:    task.TaskID,
		Detail:    string(task.Action),
	})
	writeJSON(w, http.StatusCreated, task)
}

func generateDispatchedTaskID() (string, error) {
	return generatePrefixedID("task-")
}

func generatePrefixedID(prefix string) (string, error) {
	var buf [6]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", err
	}
	return prefix + hex.EncodeToString(buf[:]), nil
}

func (cp *ControlPlane) emitCorrelationTransitions(delta correlator.CorrelationDelta, now time.Time) {
	for _, f := range delta.NewlyOpened {
		cp.publishEvent(protocol.ControlPlaneEvent{
			Type:       EventFindingOpened,
			Timestamp:  now,
			AgentID:    f.AgentID,
			TargetHost: f.TargetHost,
			JobID:      f.LastReportID,
			Detail:     f.Title,
		})
		cp.dispatchFindingWebhook(protocol.WebhookEventFindingOpened, f, now)
	}
	for _, f := range delta.NewlyResolved {
		cp.publishEvent(protocol.ControlPlaneEvent{
			Type:       EventFindingResolved,
			Timestamp:  now,
			AgentID:    f.AgentID,
			TargetHost: f.TargetHost,
			JobID:      f.LastReportID,
			Detail:     f.Title,
		})
		cp.dispatchFindingWebhook(protocol.WebhookEventFindingResolved, f, now)
	}
}

func (cp *ControlPlane) handleAdminListAgents(w http.ResponseWriter, r *http.Request) {
	agents, err := cp.store.ListAgents(r.Context())
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to list agents")
		return
	}
	if agents == nil {
		agents = []store.AgentRecord{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"agents": agents})
}

func (cp *ControlPlane) handleAdminListInventories(w http.ResponseWriter, r *http.Request) {
	invs, err := cp.store.ListHostInventories(r.Context())
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to list inventories")
		return
	}
	if invs == nil {
		invs = []protocol.HostInventory{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"inventories": invs})
}

func (cp *ControlPlane) handleAdminListPolicies(w http.ResponseWriter, r *http.Request) {
	pols, err := cp.store.ListHostPolicies(r.Context())
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to list policies")
		return
	}
	if pols == nil {
		pols = []protocol.HostExposurePolicy{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"policies": pols})
}

func (cp *ControlPlane) handleAdminUpsertPolicy(w http.ResponseWriter, r *http.Request) {
	var pol protocol.HostExposurePolicy
	if code, err := decodeJSON(w, r, &pol); err != nil {
		writeJSONError(w, code, err.Error())
		return
	}
	pol.UpdatedAt = cp.nowFn().UTC()
	if err := pol.Validate(); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := cp.store.UpsertHostPolicy(r.Context(), pol); err != nil {
		if errors.Is(err, store.ErrPolicyTargetConflict) {
			writeJSONError(w, http.StatusConflict, err.Error())
			return
		}
		writeJSONError(w, http.StatusInternalServerError, "failed to save policy")
		return
	}
	delta, err := cp.correlator.CorrelateAllWithDelta(r.Context())
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to run correlation")
		return
	}
	cp.emitCorrelationTransitions(delta, pol.UpdatedAt)
	writeJSON(w, http.StatusOK, pol)
}

func (cp *ControlPlane) handleAdminListJobs(w http.ResponseWriter, r *http.Request) {
	jobs, err := cp.store.ListPerimeterJobs(r.Context())
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to list jobs")
		return
	}
	if jobs == nil {
		jobs = []store.PerimeterJobRecord{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"jobs": jobs})
}

func (cp *ControlPlane) handleAdminEnqueueJob(w http.ResponseWriter, r *http.Request) {
	var job protocol.PerimeterAuditJob
	if code, err := decodeJSON(w, r, &job); err != nil {
		writeJSONError(w, code, err.Error())
		return
	}
	if strings.TrimSpace(job.JobID) == "" {
		jobID, err := generatePrefixedID("job-")
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, "failed to generate job_id")
			return
		}
		job.JobID = jobID
	}
	if job.CreatedAt.IsZero() {
		job.CreatedAt = cp.nowFn().UTC()
	}
	if err := job.Validate(); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := cp.store.EnqueuePerimeterJob(r.Context(), job, ""); err != nil {
		if errors.Is(err, store.ErrDuplicateID) {
			writeJSONError(w, http.StatusConflict, err.Error())
			return
		}
		writeJSONError(w, http.StatusInternalServerError, "failed to enqueue job")
		return
	}
	cp.publishEvent(protocol.ControlPlaneEvent{
		Type:       EventJobEnqueued,
		Timestamp:  cp.nowFn().UTC(),
		TargetHost: job.TargetHost,
		JobID:      job.JobID,
	})
	writeJSON(w, http.StatusCreated, job)
}

func (cp *ControlPlane) handleAdminListReports(w http.ResponseWriter, r *http.Request) {
	reps, err := cp.store.ListLatestPerimeterReports(r.Context())
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to list reports")
		return
	}
	if reps == nil {
		reps = []protocol.PerimeterAuditReport{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"reports": reps})
}

func (cp *ControlPlane) handleAdminListReportHistory(w http.ResponseWriter, r *http.Request) {
	targetHost := strings.TrimSpace(r.URL.Query().Get("target_host"))
	limit := 50
	if limitStr := strings.TrimSpace(r.URL.Query().Get("limit")); limitStr != "" {
		parsed, err := strconv.Atoi(limitStr)
		if err != nil || parsed <= 0 {
			writeJSONError(w, http.StatusBadRequest, "invalid limit parameter (must be a positive integer)")
			return
		}
		limit = parsed
	}
	reps, err := cp.store.ListPerimeterReportHistory(r.Context(), targetHost, limit)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to list report history")
		return
	}
	if reps == nil {
		reps = []protocol.PerimeterAuditReport{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"reports": reps})
}

func (cp *ControlPlane) handleAdminListFindings(w http.ResponseWriter, r *http.Request) {
	statusFilter := strings.TrimSpace(r.URL.Query().Get("status"))
	if statusFilter != "" && statusFilter != string(protocol.FindingStatusOpen) && statusFilter != string(protocol.FindingStatusResolved) {
		writeJSONError(w, http.StatusBadRequest, "invalid status filter (expected 'open' or 'resolved')")
		return
	}
	findings, err := cp.store.ListFindings(r.Context(), statusFilter)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to list findings")
		return
	}
	if findings == nil {
		findings = []protocol.SecurityFinding{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"findings": findings})
}

func (cp *ControlPlane) handleAdminListTasks(w http.ResponseWriter, r *http.Request) {
	tasks, err := cp.store.ListRemediationTasks(r.Context())
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to list tasks")
		return
	}
	if tasks == nil {
		tasks = []store.RemediationTaskRecord{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"tasks": tasks})
}

func (cp *ControlPlane) handleAdminEnqueueTask(w http.ResponseWriter, r *http.Request) {
	var task protocol.SignedRemediationTask
	if code, err := decodeJSON(w, r, &task); err != nil {
		writeJSONError(w, code, err.Error())
		return
	}
	if err := task.Validate(); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	if len(cp.adminPub) == ed25519.PublicKeySize {
		verifier, err := crypto.NewRemediationVerifier(cp.adminPub, crypto.WithClock(cp.nowFn))
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, "verifier init failed")
			return
		}
		if err := verifier.Verify(&task); err != nil {
			writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("pre-signed task verification failed: %v", err))
			return
		}
	} else {
		if _, err := base64.StdEncoding.DecodeString(task.Signature); err != nil {
			writeJSONError(w, http.StatusBadRequest, "invalid base64 signature")
			return
		}
	}

	if err := cp.store.EnqueueRemediationTask(r.Context(), task); err != nil {
		if errors.Is(err, store.ErrDuplicateID) {
			writeJSONError(w, http.StatusConflict, err.Error())
			return
		}
		writeJSONError(w, http.StatusInternalServerError, "failed to enqueue task")
		return
	}
	cp.publishEvent(protocol.ControlPlaneEvent{
		Type:      EventTaskDispatched,
		Timestamp: cp.nowFn().UTC(),
		AgentID:   task.TargetAgentID,
		TaskID:    task.TaskID,
		Detail:    string(task.Action),
	})
	writeJSON(w, http.StatusCreated, task)
}

func (cp *ControlPlane) handleAdminListRevocations(w http.ResponseWriter, r *http.Request) {
	recs, err := cp.store.ListRevokedCertificates(r.Context())
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to list revoked certificates")
		return
	}
	if recs == nil {
		recs = []store.RevokedCertRecord{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"revocations": recs})
}

func (cp *ControlPlane) handleAdminRevokeCertificate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		SerialHex string `json:"serial_hex"`
		Reason    string `json:"reason,omitempty"`
	}
	if code, err := decodeJSON(w, r, &req); err != nil {
		writeJSONError(w, code, err.Error())
		return
	}
	now := cp.nowFn().UTC()
	if err := cp.store.RevokeCertificate(r.Context(), req.SerialHex, req.Reason, now); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"status":     "revoked",
		"serial_hex": strings.TrimLeft(strings.ToLower(strings.TrimSpace(req.SerialHex)), "0x"),
		"revoked_at": now,
	})
}

// decodeJSON enforces Content-Type: application/json (mitigating browser simple-request CSRF),
// bounds the body size to 2 MiB, and rejects unknown or trailing JSON tokens.
func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) (int, error) {
	ct := strings.TrimSpace(r.Header.Get("Content-Type"))
	mediaType, _, err := mime.ParseMediaType(ct)
	if err != nil || !strings.EqualFold(mediaType, "application/json") {
		return http.StatusUnsupportedMediaType, errors.New("Content-Type must be application/json")
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxJSONBodyBytes)
	defer r.Body.Close()

	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return http.StatusBadRequest, fmt.Errorf("invalid JSON payload: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return http.StatusBadRequest, errors.New("unexpected trailing data after JSON object")
	}
	return http.StatusOK, nil
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

// LoadSecretTokenFile reads a trimmed secret token from path while rejecting group- or
// world-accessible files on Unix platforms.
func LoadSecretTokenFile(path string) (string, error) {
	info, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	if runtime.GOOS != "windows" && (info.Mode().Perm()&0o077) != 0 {
		return "", fmt.Errorf("token file %q has insecure mode %04o (expected 0600 or 0400)", path, info.Mode().Perm())
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(raw)), nil
}

// Note: os is used by LoadSecretTokenFile above; keep helper self-contained.
type tokenBucket struct {
	tokens   float64
	lastSync time.Time
}

type perAgentRateLimiter struct {
	rps     float64
	burst   float64
	mu      sync.Mutex
	buckets map[string]*tokenBucket
}

func newPerAgentRateLimiter(rps, burst float64) *perAgentRateLimiter {
	return &perAgentRateLimiter{
		rps:     rps,
		burst:   burst,
		buckets: make(map[string]*tokenBucket),
	}
}

func (l *perAgentRateLimiter) Allow(agentID string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()

	b, ok := l.buckets[agentID]
	if !ok {
		l.buckets[agentID] = &tokenBucket{
			tokens:   l.burst - 1.0,
			lastSync: now,
		}
		return true
	}

	elapsed := now.Sub(b.lastSync).Seconds()
	if elapsed > 0 {
		b.tokens += elapsed * l.rps
		if b.tokens > l.burst {
			b.tokens = l.burst
		}
		b.lastSync = now
	}
	if b.tokens < 1.0 {
		return false
	}
	b.tokens -= 1.0
	return true
}
