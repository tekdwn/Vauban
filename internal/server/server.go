// Package server implements Vauban's dual-listener HTTP control plane:
//  1. An agent-facing strict TLS 1.3 mTLS listener enforcing OrganizationalUnit role
//     isolation between role:starfort and role:sapper.
//  2. A separate local/VPN management listener serving /api/v1/admin/* and the
//     embedded web/ dashboard.
package server

import (
	"context"
	"crypto/ed25519"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/tekdwn/Vauban/internal/correlator"
	"github.com/tekdwn/Vauban/internal/store"
	"github.com/tekdwn/Vauban/pkg/crypto"
	"github.com/tekdwn/Vauban/pkg/protocol"
	"github.com/tekdwn/Vauban/web"
)

const maxJSONBodyBytes = 2 << 20 // 2 MiB request body ceiling

type contextKey int

const agentIdentityContextKey contextKey = iota

// AgentIdentity holds the verified X.509 client certificate identity extracted on every mTLS request.
type AgentIdentity struct {
	AgentID string
	Role    crypto.CertRole
}

// AgentIdentityFromContext retrieves the authenticated AgentIdentity from ctx.
func AgentIdentityFromContext(ctx context.Context) (AgentIdentity, bool) {
	id, ok := ctx.Value(agentIdentityContextKey).(AgentIdentity)
	return id, ok
}

// Config configures a ControlPlane instance.
type Config struct {
	Store           *store.Store
	Correlator      *correlator.Engine
	AgentTLSConfig  *tls.Config
	AgentListenAddr string // e.g., "0.0.0.0:8443"
	AdminListenAddr string // e.g., "127.0.0.1:9444"
	AdminToken      string // Optional Bearer token required on /api/v1/admin/*
	AdminEd25519Pub ed25519.PublicKey
	NowFn           func() time.Time
}

// ControlPlane hosts the isolated mTLS agent router and local management router.
type ControlPlane struct {
	store      *store.Store
	correlator *correlator.Engine
	agentTLS   *tls.Config
	agentAddr  string
	adminAddr  string
	adminToken string
	adminPub   ed25519.PublicKey
	nowFn      func() time.Time

	agentHTTP *http.Server
	adminHTTP *http.Server
}

// New constructs a ControlPlane from cfg.
func New(cfg Config) (*ControlPlane, error) {
	if cfg.Store == nil {
		return nil, errors.New("server: Store is required")
	}
	corr := cfg.Correlator
	if corr == nil {
		corr = correlator.New(cfg.Store, cfg.NowFn)
	}
	nowFn := cfg.NowFn
	if nowFn == nil {
		nowFn = time.Now
	}

	cp := &ControlPlane{
		store:      cfg.Store,
		correlator: corr,
		agentTLS:   cfg.AgentTLSConfig,
		agentAddr:  cfg.AgentListenAddr,
		adminAddr:  cfg.AdminListenAddr,
		adminToken: cfg.AdminToken,
		adminPub:   cfg.AdminEd25519Pub,
		nowFn:      nowFn,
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
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	return cp, nil
}

// Start binds both the mTLS agent listener and the separate local/VPN admin management
// listener and serves until ctx is cancelled or either server fails.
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

	adminLn, err := net.Listen("tcp", cp.adminAddr)
	if err != nil {
		_ = agentLn.Close()
		return fmt.Errorf("server: listen admin %q: %w", cp.adminAddr, err)
	}

	return cp.ServeListeners(ctx, agentLn, adminLn)
}

// ServeListeners runs the agent HTTP server on agentLn and the admin HTTP server on adminLn
// until ctx is cancelled.
func (cp *ControlPlane) ServeListeners(ctx context.Context, agentLn, adminLn net.Listener) error {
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

// Shutdown gracefully stops both listeners.
func (cp *ControlPlane) Shutdown(ctx context.Context) error {
	errA := cp.agentHTTP.Shutdown(ctx)
	errB := cp.adminHTTP.Shutdown(ctx)
	return errors.Join(errA, errB)
}

// AgentHandler returns the HTTP handler mounted on the strict mTLS agent listener.
// Every request undergoes X.509 CN + OU role extraction and strict prefix isolation:
//   - /api/v1/starfort/* -> role:starfort ONLY
//   - /api/v1/sapper/*   -> role:sapper ONLY
//   - all other routes (including /api/v1/admin/*) -> 403 Forbidden
func (cp *ControlPlane) AgentHandler() http.Handler {
	mux := http.NewServeMux()

	// starfort internal agent endpoints
	mux.HandleFunc("POST /api/v1/starfort/heartbeat", cp.handleStarfortHeartbeat)
	mux.HandleFunc("POST /api/v1/starfort/inventory", cp.handleStarfortInventory)
	mux.HandleFunc("GET /api/v1/starfort/tasks", cp.handleStarfortPollTasks)
	mux.HandleFunc("POST /api/v1/starfort/tasks", cp.handleStarfortCompleteTask)

	// sapper external perimeter auditor endpoints
	mux.HandleFunc("GET /api/v1/sapper/jobs", cp.handleSapperPollJobs)
	mux.HandleFunc("POST /api/v1/sapper/reports", cp.handleSapperSubmitReport)

	return cp.agentRoleMiddleware(mux)
}

// AdminHandler returns the HTTP handler mounted on the separate local/VPN management listener,
// serving /api/v1/admin/* and the embedded web/ static dashboard.
func (cp *ControlPlane) AdminHandler() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /api/v1/admin/agents", cp.handleAdminListAgents)
	mux.HandleFunc("GET /api/v1/admin/inventories", cp.handleAdminListInventories)
	mux.HandleFunc("GET /api/v1/admin/policies", cp.handleAdminListPolicies)
	mux.HandleFunc("PUT /api/v1/admin/policies", cp.handleAdminUpsertPolicy)
	mux.HandleFunc("POST /api/v1/admin/policies", cp.handleAdminUpsertPolicy)
	mux.HandleFunc("GET /api/v1/admin/jobs", cp.handleAdminListJobs)
	mux.HandleFunc("POST /api/v1/admin/jobs", cp.handleAdminEnqueueJob)
	mux.HandleFunc("GET /api/v1/admin/reports", cp.handleAdminListReports)
	mux.HandleFunc("GET /api/v1/admin/findings", cp.handleAdminListFindings)
	mux.HandleFunc("GET /api/v1/admin/tasks", cp.handleAdminListTasks)
	mux.HandleFunc("POST /api/v1/admin/tasks", cp.handleAdminEnqueueTask)

	staticSub, err := fs.Sub(web.StaticFS, "static")
	if err == nil {
		mux.Handle("/", http.FileServerFS(staticSub))
	}

	return cp.adminAuthMiddleware(mux)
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
		if agentID == "" || protocol.ContainsShellMetacharacters(agentID) {
			writeJSONError(w, http.StatusForbidden, "invalid client certificate CommonName")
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
			// Explicitly deny /api/v1/admin/* and all non-agent paths on the mTLS listener with 403.
			writeJSONError(w, http.StatusForbidden, "forbidden: route not accessible with agent client certificate")
			return
		}

		ctx := context.WithValue(r.Context(), agentIdentityContextKey, AgentIdentity{
			AgentID: agentID,
			Role:    role,
		})
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func (cp *ControlPlane) adminAuthMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Apply strict baseline security headers to the embedded dashboard and admin API.
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")

		// Invariant 2: Administrative and dashboard routes cannot be accessed with agent certificates.
		if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
			writeJSONError(w, http.StatusForbidden, "forbidden: agent client certificates cannot access admin listener")
			return
		}

		if cp.adminToken != "" && strings.HasPrefix(r.URL.Path, "/api/v1/admin/") {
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

// --- Starfort mTLS Handlers ---

func (cp *ControlPlane) handleStarfortHeartbeat(w http.ResponseWriter, r *http.Request) {
	id, _ := AgentIdentityFromContext(r.Context())
	var req protocol.HeartbeatRequest
	if r.ContentLength != 0 {
		if err := decodeJSON(w, r, &req); err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		if err := req.Validate(); err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
	}

	now := cp.nowFn().UTC()
	if err := cp.store.UpsertAgent(r.Context(), id.AgentID, string(id.Role), req.Hostname, req.Version, now); err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, store.ErrAgentRoleConflict) {
			status = http.StatusForbidden
		}
		writeJSONError(w, status, err.Error())
		return
	}

	pending, err := cp.store.CountPendingRemediationTasks(r.Context(), id.AgentID)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to count pending tasks")
		return
	}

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
	if err := decodeJSON(w, r, &inv); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	if inv.AgentID == "" {
		inv.AgentID = id.AgentID
	} else if inv.AgentID != id.AgentID {
		writeJSONError(w, http.StatusForbidden, "inventory agent_id does not match client certificate CN")
		return
	}
	if err := inv.Validate(); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	now := cp.nowFn().UTC()
	if err := cp.store.UpsertAgent(r.Context(), id.AgentID, string(id.Role), inv.Hostname, "", now); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := cp.store.SaveHostInventory(r.Context(), inv); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}

	findings, err := cp.correlator.CorrelateAll(r.Context())
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"status":        "accepted",
		"agent_id":      id.AgentID,
		"open_findings": len(findings),
	})
}

func (cp *ControlPlane) handleStarfortPollTasks(w http.ResponseWriter, r *http.Request) {
	id, _ := AgentIdentityFromContext(r.Context())
	now := cp.nowFn().UTC()
	_ = cp.store.UpsertAgent(r.Context(), id.AgentID, string(id.Role), "", "", now)

	tasks, err := cp.store.ClaimRemediationTasks(r.Context(), id.AgentID, 10, now)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to claim remediation tasks")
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
	if err := decodeJSON(w, r, &res); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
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
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	task, err := cp.store.CompleteRemediationTask(r.Context(), res)
	if err != nil {
		switch {
		case errors.Is(err, store.ErrNotFound):
			writeJSONError(w, http.StatusNotFound, err.Error())
		case errors.Is(err, store.ErrTaskOwnership):
			writeJSONError(w, http.StatusForbidden, err.Error())
		default:
			writeJSONError(w, http.StatusInternalServerError, err.Error())
		}
		return
	}

	verificationJobs, err := cp.correlator.OnRemediationCompleted(r.Context(), *task, res)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"status":                     "recorded",
		"task_id":                    res.TaskID,
		"verification_jobs_enqueued": len(verificationJobs),
	})
}

// --- Sapper mTLS Handlers ---

func (cp *ControlPlane) handleSapperPollJobs(w http.ResponseWriter, r *http.Request) {
	id, _ := AgentIdentityFromContext(r.Context())
	now := cp.nowFn().UTC()
	_ = cp.store.UpsertAgent(r.Context(), id.AgentID, string(id.Role), "", "", now)

	jobs, err := cp.store.ClaimPerimeterJobs(r.Context(), id.AgentID, 5, now)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to claim perimeter jobs")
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
	if err := decodeJSON(w, r, &rep); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	if rep.AgentID == "" {
		rep.AgentID = id.AgentID
	} else if rep.AgentID != id.AgentID {
		writeJSONError(w, http.StatusForbidden, "report agent_id does not match client certificate CN")
		return
	}
	if err := rep.Validate(); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	now := cp.nowFn().UTC()
	_ = cp.store.UpsertAgent(r.Context(), id.AgentID, string(id.Role), "", "", now)

	if err := cp.store.SavePerimeterReport(r.Context(), rep); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}

	findings, err := cp.correlator.CorrelateAll(r.Context())
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"status":        "accepted",
		"job_id":        rep.JobID,
		"open_findings": len(findings),
	})
}

// --- Admin Local/VPN Management Handlers ---

func (cp *ControlPlane) handleAdminListAgents(w http.ResponseWriter, r *http.Request) {
	agents, err := cp.store.ListAgents(r.Context())
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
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
		writeJSONError(w, http.StatusInternalServerError, err.Error())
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
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if pols == nil {
		pols = []protocol.HostExposurePolicy{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"policies": pols})
}

func (cp *ControlPlane) handleAdminUpsertPolicy(w http.ResponseWriter, r *http.Request) {
	var pol protocol.HostExposurePolicy
	if err := decodeJSON(w, r, &pol); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	pol.UpdatedAt = cp.nowFn().UTC()
	if err := pol.Validate(); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := cp.store.UpsertHostPolicy(r.Context(), pol); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if _, err := cp.correlator.CorrelateAll(r.Context()); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, pol)
}

func (cp *ControlPlane) handleAdminListJobs(w http.ResponseWriter, r *http.Request) {
	jobs, err := cp.store.ListPerimeterJobs(r.Context())
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if jobs == nil {
		jobs = []store.PerimeterJobRecord{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"jobs": jobs})
}

func (cp *ControlPlane) handleAdminEnqueueJob(w http.ResponseWriter, r *http.Request) {
	var job protocol.PerimeterAuditJob
	if err := decodeJSON(w, r, &job); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	if job.CreatedAt.IsZero() {
		job.CreatedAt = cp.nowFn().UTC()
	}
	if err := job.Validate(); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := cp.store.EnqueuePerimeterJob(r.Context(), job, ""); err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, store.ErrDuplicateID) {
			status = http.StatusConflict
		}
		writeJSONError(w, status, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, job)
}

func (cp *ControlPlane) handleAdminListReports(w http.ResponseWriter, r *http.Request) {
	reps, err := cp.store.ListLatestPerimeterReports(r.Context())
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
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
		writeJSONError(w, http.StatusInternalServerError, err.Error())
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
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if tasks == nil {
		tasks = []store.RemediationTaskRecord{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"tasks": tasks})
}

func (cp *ControlPlane) handleAdminEnqueueTask(w http.ResponseWriter, r *http.Request) {
	var task protocol.SignedRemediationTask
	if err := decodeJSON(w, r, &task); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := task.Validate(); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	// Optional control-plane pre-flight verification using the pinned admin Ed25519 PUBLIC key
	// (vauban-server never holds the private signing key; starfort still verifies independently).
	if len(cp.adminPub) == ed25519.PublicKeySize {
		verifier, err := crypto.NewRemediationVerifier(cp.adminPub, crypto.WithClock(cp.nowFn))
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, err.Error())
			return
		}
		if err := verifier.Verify(&task); err != nil {
			writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("pre-signed task verification failed: %v", err))
			return
		}
	} else {
		// Still ensure signature base64 decodes cleanly.
		if _, err := base64.StdEncoding.DecodeString(task.Signature); err != nil {
			writeJSONError(w, http.StatusBadRequest, "invalid base64 signature")
			return
		}
	}

	if err := cp.store.EnqueueRemediationTask(r.Context(), task); err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, store.ErrDuplicateID) {
			status = http.StatusConflict
		}
		writeJSONError(w, status, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, task)
}

func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxJSONBodyBytes)
	defer r.Body.Close()

	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("invalid JSON payload: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return errors.New("unexpected trailing data after JSON object")
	}
	return nil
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
