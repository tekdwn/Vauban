package store

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/tekdwn/Vauban/pkg/crypto"
	"github.com/tekdwn/Vauban/pkg/protocol"
)

func TestSQLiteStoreLifecycleAndAuditHardening(t *testing.T) {
	ctx := context.Background()
	st, err := Open(":memory:")
	if err != nil {
		t.Fatalf("Open(:memory:) failed: %v", err)
	}
	defer st.Close()

	now := time.Date(2026, 12, 22, 14, 0, 0, 0, time.UTC)

	// 1. Agent registration & role conflict prevention.
	if err := st.UpsertAgent(ctx, "starfort-01", string(crypto.RoleStarfort), "db01.internal", "0.1.0", now); err != nil {
		t.Fatalf("UpsertAgent starfort: %v", err)
	}
	if err := st.UpsertAgent(ctx, "starfort-01", string(crypto.RoleSapper), "spoof.ext", "0.1.0", now.Add(time.Minute)); !errors.Is(err, ErrAgentRoleConflict) {
		t.Fatalf("expected ErrAgentRoleConflict on role switch, got %v", err)
	}

	// 2. HostExposurePolicy target conflict prevention (Medium #7).
	if err := st.UpsertHostPolicy(ctx, protocol.HostExposurePolicy{
		AgentID:         "starfort-01",
		ExternalTargets: []string{"edge.vauban.example.com"},
	}); err != nil {
		t.Fatalf("UpsertHostPolicy starfort-01: %v", err)
	}
	if err := st.UpsertHostPolicy(ctx, protocol.HostExposurePolicy{
		AgentID:         "starfort-02",
		ExternalTargets: []string{"EDGE.vauban.example.com"},
	}); !errors.Is(err, ErrPolicyTargetConflict) {
		t.Fatalf("expected ErrPolicyTargetConflict on duplicate external_target, got %v", err)
	}

	// 3. RemediationTask strict state machine (Medium #6): queued -> dispatched -> write-once completed.
	_, adminPriv, err := crypto.GenerateEd25519KeyPair()
	if err != nil {
		t.Fatalf("GenerateEd25519KeyPair: %v", err)
	}
	task := protocol.SignedRemediationTask{
		TaskID:        "task-store-001",
		TargetAgentID: "starfort-01",
		Action:        protocol.ActionReloadService,
		Parameters: protocol.ActionParameters{
			ReloadService: &protocol.ReloadServiceParams{UnitName: "postgresql.service"},
		},
		IssuedAt:  now,
		ExpiresAt: now.Add(15 * time.Minute),
	}
	_ = crypto.SignRemediationTask(adminPriv, &task)
	if err := st.EnqueueRemediationTask(ctx, task); err != nil {
		t.Fatalf("EnqueueRemediationTask: %v", err)
	}

	// Completing a queued (un-dispatched) task must fail with ErrInvalidTaskState.
	if _, err := st.CompleteRemediationTask(ctx, protocol.RemediationTaskResult{
		TaskID:      "task-store-001",
		AgentID:     "starfort-01",
		Status:      protocol.TaskStatusSucceeded,
		CompletedAt: now,
	}); !errors.Is(err, ErrInvalidTaskState) {
		t.Fatalf("expected ErrInvalidTaskState when completing un-dispatched task, got %v", err)
	}

	claimed, err := st.ClaimRemediationTasks(ctx, "starfort-01", 10, now)
	if err != nil || len(claimed) != 1 {
		t.Fatalf("ClaimRemediationTasks: %+v, err=%v", claimed, err)
	}

	// Wrong agent attempting to complete starfort-01's task fails with ErrTaskOwnership.
	if _, err := st.CompleteRemediationTask(ctx, protocol.RemediationTaskResult{
		TaskID:      "task-store-001",
		AgentID:     "starfort-02",
		Status:      protocol.TaskStatusSucceeded,
		CompletedAt: now.Add(time.Minute),
	}); !errors.Is(err, ErrTaskOwnership) {
		t.Fatalf("expected ErrTaskOwnership, got %v", err)
	}

	// First legitimate completion succeeds.
	if _, err := st.CompleteRemediationTask(ctx, protocol.RemediationTaskResult{
		TaskID:      "task-store-001",
		AgentID:     "starfort-01",
		Status:      protocol.TaskStatusSucceeded,
		Detail:      "reloaded postgresql.service",
		CompletedAt: now.Add(time.Minute),
	}); err != nil {
		t.Fatalf("CompleteRemediationTask: %v", err)
	}

	// Repeated completion must fail with ErrTaskAlreadyCompleted (prevents flooding sapper queue).
	if _, err := st.CompleteRemediationTask(ctx, protocol.RemediationTaskResult{
		TaskID:      "task-store-001",
		AgentID:     "starfort-01",
		Status:      protocol.TaskStatusSucceeded,
		CompletedAt: now.Add(2 * time.Minute),
	}); !errors.Is(err, ErrTaskAlreadyCompleted) {
		t.Fatalf("expected ErrTaskAlreadyCompleted on duplicate completion, got %v", err)
	}

	// 4. PerimeterJob lease cap, lease expiry, write-once report validation, and server-time ordering (High #2 & Medium #6).
	for _, id := range []string{"job-1", "job-2", "job-3"} {
		if err := st.EnqueuePerimeterJob(ctx, protocol.PerimeterAuditJob{
			JobID:      id,
			TargetHost: "edge.vauban.example.com",
			Ports:      []uint16{443},
			CreatedAt:  now,
		}, ""); err != nil {
			t.Fatalf("EnqueuePerimeterJob(%s): %v", id, err)
		}
	}

	// Invented job_id must be rejected.
	if err := st.SavePerimeterReport(ctx, protocol.PerimeterAuditReport{
		JobID:       "job-invented-999",
		AgentID:     "sapper-01",
		TargetHost:  "edge.vauban.example.com",
		AuditedAt:   now,
		PortResults: []protocol.PortReachability{{Port: 443, Reachable: false}},
	}, now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound on invented job_id, got %v", err)
	}

	// Unleased job-1 cannot accept a report yet.
	if err := st.SavePerimeterReport(ctx, protocol.PerimeterAuditReport{
		JobID:       "job-1",
		AgentID:     "sapper-01",
		TargetHost:  "edge.vauban.example.com",
		AuditedAt:   now,
		PortResults: []protocol.PortReachability{{Port: 443, Reachable: false}},
	}, now); !errors.Is(err, ErrInvalidJobState) {
		t.Fatalf("expected ErrInvalidJobState on unleased job, got %v", err)
	}

	// sapper-01 claims jobs: capped at MaxActiveLeasesPerSapper (1), leaving job-2 and job-3 available!
	leased, err := st.ClaimPerimeterJobs(ctx, "sapper-01", 10, now)
	if err != nil || len(leased) != MaxActiveLeasesPerSapper || leased[0].JobID != "job-1" {
		t.Fatalf("expected 1 leased job (job-1), got %+v (err=%v)", leased, err)
	}
	leasedMore, err := st.ClaimPerimeterJobs(ctx, "sapper-01", 10, now)
	if err != nil || len(leasedMore) != 0 {
		t.Fatalf("expected 0 extra jobs while at active lease cap, got %d", len(leasedMore))
	}

	// sapper-02 cannot submit a report for job-1 leased to sapper-01.
	if err := st.SavePerimeterReport(ctx, protocol.PerimeterAuditReport{
		JobID:       "job-1",
		AgentID:     "sapper-02",
		TargetHost:  "edge.vauban.example.com",
		AuditedAt:   now,
		PortResults: []protocol.PortReachability{{Port: 443, Reachable: false}},
	}, now); !errors.Is(err, ErrJobLeaseMismatch) {
		t.Fatalf("expected ErrJobLeaseMismatch, got %v", err)
	}

	// sapper-01 cannot swap target_host on job-1.
	if err := st.SavePerimeterReport(ctx, protocol.PerimeterAuditReport{
		JobID:       "job-1",
		AgentID:     "sapper-01",
		TargetHost:  "other.vauban.example.com",
		AuditedAt:   now,
		PortResults: []protocol.PortReachability{{Port: 443, Reachable: false}},
	}, now); !errors.Is(err, ErrJobTargetMismatch) {
		t.Fatalf("expected ErrJobTargetMismatch, got %v", err)
	}

	// Slow-job regression: job-1 finishes after 75s (within 3m lease TTL!) with a year-2099 AuditedAt.
	farFuture := time.Date(2099, 1, 1, 0, 0, 0, 0, time.UTC)
	if err := st.SavePerimeterReport(ctx, protocol.PerimeterAuditReport{
		JobID:       "job-1",
		AgentID:     "sapper-01",
		TargetHost:  "edge.vauban.example.com",
		AuditedAt:   farFuture,
		PortResults: []protocol.PortReachability{{Port: 443, Reachable: false}},
	}, now.Add(75*time.Second)); err != nil {
		t.Fatalf("SavePerimeterReport slow 75s job-1 failed: %v", err)
	}

	// Write-once check: sapper-01 cannot overwrite job-1's completed report.
	if err := st.SavePerimeterReport(ctx, protocol.PerimeterAuditReport{
		JobID:       "job-1",
		AgentID:     "sapper-01",
		TargetHost:  "edge.vauban.example.com",
		AuditedAt:   now,
		PortResults: []protocol.PortReachability{{Port: 443, Reachable: true}},
	}, now.Add(80*time.Second)); !errors.Is(err, ErrJobAlreadyCompleted) {
		t.Fatalf("expected ErrJobAlreadyCompleted on report overwrite attempt, got %v", err)
	}

	// Rogue-sapper anti-starvation regression:
	// sapper-rogue claims job-2 and sapper-other claims job-3 at t0 = now + 90s; neither reports.
	t0 := now.Add(90 * time.Second)
	rogueClaim, err := st.ClaimPerimeterJobs(ctx, "sapper-rogue", 1, t0)
	if err != nil || len(rogueClaim) != 1 || rogueClaim[0].JobID != "job-2" {
		t.Fatalf("expected sapper-rogue to claim job-2, got %+v", rogueClaim)
	}
	otherClaim, err := st.ClaimPerimeterJobs(ctx, "sapper-other", 1, t0)
	if err != nil || len(otherClaim) != 1 || otherClaim[0].JobID != "job-3" {
		t.Fatalf("expected sapper-other to claim job-3, got %+v", otherClaim)
	}

	// Advance just past PerimeterJobLeaseTTL (3m + 10s):
	// If sapper-rogue polls aggressively to re-lock job-2, it CANNOT re-claim job-2 (cooldown 9m),
	// whereas sapper-02 (honest) immediately reclaims job-2 and completes it!
	afterExpiry := t0.Add(PerimeterJobLeaseTTL + 10*time.Second)
	// First test when job-3 is still active (bump job-3 lease so only job-2 is expired):
	_, _ = st.db.ExecContext(ctx, `UPDATE perimeter_jobs SET leased_at = ? WHERE job_id = 'job-3'`, formatTime(afterExpiry))

	rogueRetry, err := st.ClaimPerimeterJobs(ctx, "sapper-rogue", 1, afterExpiry)
	if err != nil || len(rogueRetry) != 0 {
		t.Fatalf("expected fast-polling sapper-rogue to be barred from re-claiming expired job-2 during cooldown, got %+v (err=%v)", rogueRetry, err)
	}

	reclaimed, err := st.ClaimPerimeterJobs(ctx, "sapper-02", 1, afterExpiry)
	if err != nil || len(reclaimed) != 1 || reclaimed[0].JobID != "job-2" {
		t.Fatalf("expected honest sapper-02 to reclaim expired job-2, got %+v (err=%v)", reclaimed, err)
	}
	if err := st.SavePerimeterReport(ctx, protocol.PerimeterAuditReport{
		JobID:       "job-2",
		AgentID:     "sapper-02",
		TargetHost:  "edge.vauban.example.com",
		AuditedAt:   afterExpiry,
		PortResults: []protocol.PortReachability{{Port: 443, Reachable: true}},
	}, afterExpiry.Add(5*time.Second)); err != nil {
		t.Fatalf("SavePerimeterReport job-2: %v", err)
	}

	// Verify server-sequence ordering wins over sapper-01's year-2099 AuditedAt!
	latestReports, err := st.ListLatestPerimeterReports(ctx)
	if err != nil || len(latestReports) != 1 || latestReports[0].JobID != "job-2" || !latestReports[0].PortResults[0].Reachable {
		t.Fatalf("expected job-2 (latest server receipt) to supersede 2099-dated job-1, got %+v (err=%v)", latestReports, err)
	}

	// 5. Certificate revocation persistence (Medium #8).
	if err := st.RevokeCertificate(ctx, "0xDEADBEEF01", "stolen VPS", afterExpiry); err != nil {
		t.Fatalf("RevokeCertificate: %v", err)
	}
	revoked, err := st.IsCertificateRevoked(ctx, "deadbeef01")
	if err != nil || !revoked {
		t.Fatalf("expected deadbeef01 to be revoked, got revoked=%v err=%v", revoked, err)
	}
}

func TestMigrateLegacyV1PerimeterReportsDatabase(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "legacy_v1.db")
	rawDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("sql.Open legacy db: %v", err)
	}
	// Create the exact pre-migration v1 perimeter_reports schema (without report_seq).
	_, err = rawDB.Exec(`
CREATE TABLE perimeter_reports (
	job_id       TEXT PRIMARY KEY,
	agent_id     TEXT NOT NULL,
	target_host  TEXT NOT NULL,
	audited_at   TEXT NOT NULL,
	payload_json TEXT NOT NULL,
	stored_at    TEXT NOT NULL
);
INSERT INTO perimeter_reports (job_id, agent_id, target_host, audited_at, payload_json, stored_at)
VALUES (
	'job-legacy-001',
	'sapper-v1',
	'legacy.vauban.example.com',
	'2026-12-22T10:00:00Z',
	'{"job_id":"job-legacy-001","agent_id":"sapper-v1","target_host":"legacy.vauban.example.com","ownership_verified":true,"audited_at":"2026-12-22T10:00:00Z","port_results":[{"port":443,"reachable":true}]}',
	'2026-12-22T10:00:01Z'
);
`)
	_ = rawDB.Close()
	if err != nil {
		t.Fatalf("seed legacy v1 table: %v", err)
	}

	// Opening via store.Open must transparently migrate perimeter_reports and preserve existing data.
	st, err := Open(dbPath)
	if err != nil {
		t.Fatalf("store.Open on legacy v1 database failed: %v", err)
	}
	defer st.Close()

	reps, err := st.ListLatestPerimeterReports(context.Background())
	if err != nil || len(reps) != 1 || reps[0].JobID != "job-legacy-001" {
		t.Fatalf("expected migrated legacy report intact, got %+v (err=%v)", reps, err)
	}
}
