// Package store implements SQLite-backed persistence for vauban-server using
// the pure-Go modernc.org/sqlite driver.
package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	_ "modernc.org/sqlite"

	"github.com/tekdwn/Vauban/pkg/protocol"
)

// Sentinel errors returned by Store operations.
var (
	ErrNotFound              = errors.New("store: record not found")
	ErrDuplicateID           = errors.New("store: duplicate identifier")
	ErrAgentRoleConflict     = errors.New("store: agent_id already registered under a different certificate role")
	ErrTaskOwnership         = errors.New("store: remediation task does not belong to reporting agent")
	ErrInvalidTaskState      = errors.New("store: remediation task must be in dispatched state")
	ErrTaskAlreadyCompleted  = errors.New("store: remediation task has already been completed")
	ErrJobLeaseMismatch      = errors.New("store: perimeter job is not leased to reporting sapper agent")
	ErrJobTargetMismatch     = errors.New("store: perimeter report target_host does not match job target_host")
	ErrJobAlreadyCompleted   = errors.New("store: perimeter job report has already been submitted")
	ErrInvalidJobState       = errors.New("store: perimeter job is not currently leased")
	ErrPolicyTargetConflict  = errors.New("store: external_target is already assigned to another host policy")
)

// RemediationTaskState tracks server-side lifecycle of a SignedRemediationTask.
const (
	TaskStateQueued     = "queued"
	TaskStateDispatched = "dispatched"
	TaskStateSucceeded  = "succeeded"
	TaskStateFailed     = "failed"
)

// PerimeterJobState tracks server-side lifecycle of a PerimeterAuditJob.
const (
	JobStateQueued    = "queued"
	JobStateLeased    = "leased"
	JobStateCompleted = "completed"
)

// Queue leasing bounds mitigating rogue-sapper queue draining, starvation, and slow-job expiry.
// Each poll claims 1 job (MaxActiveLeasesPerSapper = 1) with a 3-minute lease (vs. 60s default job
// timeout, leaving a 2-minute margin). A sapper that lets a lease expire without reporting is barred
// from re-claiming that same job for SameSapperReclaimCooldown (9m), giving healthy sappers an
// exclusive 6-minute window so a fast-polling rogue sapper cannot starve the oldest job.
const (
	PerimeterJobLeaseTTL      = 3 * time.Minute
	SameSapperReclaimCooldown = 3 * PerimeterJobLeaseTTL
	MaxActiveLeasesPerSapper  = 1
)

// AgentRecord represents a registered starfort or sapper agent in SQLite.
type AgentRecord struct {
	AgentID      string    `json:"agent_id"`
	Role         string    `json:"role"`
	Hostname     string    `json:"hostname,omitempty"`
	Version      string    `json:"version,omitempty"`
	RegisteredAt time.Time `json:"registered_at"`
	LastSeenAt   time.Time `json:"last_seen_at"`
}

// RemediationTaskRecord wraps a stored SignedRemediationTask with queue lifecycle metadata.
type RemediationTaskRecord struct {
	Task         protocol.SignedRemediationTask `json:"task"`
	Status       string                         `json:"status"`
	ResultDetail string                         `json:"result_detail,omitempty"`
	CreatedAt    time.Time                      `json:"created_at"`
	DispatchedAt *time.Time                     `json:"dispatched_at,omitempty"`
	CompletedAt  *time.Time                     `json:"completed_at,omitempty"`
}

// PerimeterJobRecord wraps a stored PerimeterAuditJob with queue lifecycle metadata.
type PerimeterJobRecord struct {
	Job               protocol.PerimeterAuditJob `json:"job"`
	Status            string                     `json:"status"`
	LeasedBy          string                     `json:"leased_by,omitempty"`
	TriggeredByTaskID string                     `json:"triggered_by_task_id,omitempty"`
	CreatedAt         time.Time                  `json:"created_at"`
	LeasedAt          *time.Time                 `json:"leased_at,omitempty"`
	CompletedAt       *time.Time                 `json:"completed_at,omitempty"`
}

// RevokedCertRecord records a revoked X.509 certificate serial number.
type RevokedCertRecord struct {
	SerialHex string    `json:"serial_hex"`
	Reason    string    `json:"reason,omitempty"`
	RevokedAt time.Time `json:"revoked_at"`
}

// Store persists Vauban control-plane state in SQLite.
type Store struct {
	db *sql.DB
}

// Open initializes a SQLite database connection (file path or ":memory:") and runs
// idempotent schema migrations.
func Open(dsn string) (*Store, error) {
	if dsn == "" {
		return nil, errors.New("store: empty SQLite DSN")
	}
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("store: open sqlite %q: %w", dsn, err)
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)

	s := &Store{db: db}
	if err := s.initSchema(context.Background()); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

// Close closes the underlying SQLite database handle.
func (s *Store) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

func (s *Store) initSchema(ctx context.Context) error {
	const corePragmas = `
PRAGMA foreign_keys = ON;
PRAGMA busy_timeout = 5000;
`
	if _, err := s.db.ExecContext(ctx, corePragmas); err != nil {
		return fmt.Errorf("store: set pragmas: %w", err)
	}

	// Migrate pre-existing v1 perimeter_reports tables (which lacked report_seq) before
	// creating indexes referencing report_seq.
	if err := s.migrateLegacyPerimeterReports(ctx); err != nil {
		return err
	}

	const schema = `
CREATE TABLE IF NOT EXISTS agents (
	agent_id      TEXT PRIMARY KEY,
	role          TEXT NOT NULL,
	hostname      TEXT NOT NULL DEFAULT '',
	version       TEXT NOT NULL DEFAULT '',
	registered_at TEXT NOT NULL,
	last_seen_at  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS host_inventories (
	agent_id     TEXT PRIMARY KEY,
	hostname     TEXT NOT NULL,
	collected_at TEXT NOT NULL,
	payload_json TEXT NOT NULL,
	updated_at   TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS host_policies (
	agent_id     TEXT PRIMARY KEY,
	payload_json TEXT NOT NULL,
	updated_at   TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS remediation_tasks (
	task_id         TEXT PRIMARY KEY,
	target_agent_id TEXT NOT NULL,
	action          TEXT NOT NULL,
	status          TEXT NOT NULL,
	payload_json    TEXT NOT NULL,
	result_detail   TEXT NOT NULL DEFAULT '',
	created_at      TEXT NOT NULL,
	dispatched_at   TEXT NOT NULL DEFAULT '',
	completed_at    TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_remediation_tasks_agent_status
	ON remediation_tasks(target_agent_id, status);

CREATE TABLE IF NOT EXISTS perimeter_jobs (
	job_id               TEXT PRIMARY KEY,
	target_host          TEXT NOT NULL,
	status               TEXT NOT NULL,
	leased_by            TEXT NOT NULL DEFAULT '',
	triggered_by_task_id TEXT NOT NULL DEFAULT '',
	payload_json         TEXT NOT NULL,
	created_at           TEXT NOT NULL,
	leased_at            TEXT NOT NULL DEFAULT '',
	completed_at         TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_perimeter_jobs_status
	ON perimeter_jobs(status, created_at);

CREATE TABLE IF NOT EXISTS perimeter_reports (
	report_seq   INTEGER PRIMARY KEY AUTOINCREMENT,
	job_id       TEXT NOT NULL UNIQUE,
	agent_id     TEXT NOT NULL,
	target_host  TEXT NOT NULL,
	audited_at   TEXT NOT NULL,
	payload_json TEXT NOT NULL,
	stored_at    TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_perimeter_reports_target_seq
	ON perimeter_reports(target_host, report_seq DESC);

CREATE TABLE IF NOT EXISTS security_findings (
	finding_id         TEXT PRIMARY KEY,
	category           TEXT NOT NULL,
	rule               TEXT NOT NULL,
	severity           TEXT NOT NULL,
	status             TEXT NOT NULL,
	agent_id           TEXT NOT NULL DEFAULT '',
	hostname           TEXT NOT NULL DEFAULT '',
	target_host        TEXT NOT NULL,
	port               INTEGER NOT NULL,
	title              TEXT NOT NULL,
	description        TEXT NOT NULL,
	first_seen_at      TEXT NOT NULL,
	last_seen_at       TEXT NOT NULL,
	resolved_at        TEXT NOT NULL DEFAULT '',
	last_report_job_id TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_security_findings_status
	ON security_findings(status, target_host);

CREATE TABLE IF NOT EXISTS revoked_certificates (
	serial_hex TEXT PRIMARY KEY,
	reason     TEXT NOT NULL DEFAULT '',
	revoked_at TEXT NOT NULL
);
`
	if _, err := s.db.ExecContext(ctx, schema); err != nil {
		return fmt.Errorf("store: migrate schema: %w", err)
	}
	return nil
}

func (s *Store) migrateLegacyPerimeterReports(ctx context.Context) error {
	rows, err := s.db.QueryContext(ctx, `PRAGMA table_info(perimeter_reports)`)
	if err != nil {
		return fmt.Errorf("store: inspect perimeter_reports schema: %w", err)
	}
	var tableExists bool
	var hasReportSeq bool
	for rows.Next() {
		tableExists = true
		var cid, notNull, pk int
		var name, colType string
		var dflt sql.NullString
		if err := rows.Scan(&cid, &name, &colType, &notNull, &dflt, &pk); err != nil {
			_ = rows.Close()
			return err
		}
		if strings.EqualFold(name, "report_seq") {
			hasReportSeq = true
		}
	}
	if err := rows.Close(); err != nil {
		return err
	}
	if !tableExists || hasReportSeq {
		return nil
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	const migrateSQL = `
CREATE TABLE perimeter_reports_v2 (
	report_seq   INTEGER PRIMARY KEY AUTOINCREMENT,
	job_id       TEXT NOT NULL UNIQUE,
	agent_id     TEXT NOT NULL,
	target_host  TEXT NOT NULL,
	audited_at   TEXT NOT NULL,
	payload_json TEXT NOT NULL,
	stored_at    TEXT NOT NULL
);
INSERT INTO perimeter_reports_v2 (job_id, agent_id, target_host, audited_at, payload_json, stored_at)
	SELECT job_id, agent_id, target_host, audited_at, payload_json, stored_at
	FROM perimeter_reports
	ORDER BY stored_at ASC, rowid ASC;
DROP TABLE perimeter_reports;
ALTER TABLE perimeter_reports_v2 RENAME TO perimeter_reports;
`
	if _, err := tx.ExecContext(ctx, migrateSQL); err != nil {
		return fmt.Errorf("store: migrate legacy perimeter_reports table: %w", err)
	}
	return tx.Commit()
}

// RevokeCertificate adds a lowercase hex X.509 certificate serial number to the revocation table.
func (s *Store) RevokeCertificate(ctx context.Context, serialHex, reason string, now time.Time) error {
	clean := strings.TrimLeft(strings.ToLower(strings.TrimSpace(serialHex)), "0x")
	if clean == "" || protocol.ContainsShellMetacharacters(clean) {
		return errors.New("store: invalid certificate serial_hex")
	}
	for _, r := range clean {
		if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f')) {
			return errors.New("store: certificate serial_hex must be hexadecimal")
		}
	}
	if len(reason) > 512 {
		reason = reason[:512]
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO revoked_certificates (serial_hex, reason, revoked_at)
		 VALUES (?, ?, ?)
		 ON CONFLICT(serial_hex) DO UPDATE SET
		   reason     = excluded.reason,
		   revoked_at = excluded.revoked_at`,
		clean, reason, formatTime(now),
	)
	return err
}

// IsCertificateRevoked reports whether serialHex is recorded in revoked_certificates.
func (s *Store) IsCertificateRevoked(ctx context.Context, serialHex string) (bool, error) {
	clean := strings.TrimLeft(strings.ToLower(strings.TrimSpace(serialHex)), "0x")
	if clean == "" {
		return false, nil
	}
	var exists int
	err := s.db.QueryRowContext(ctx,
		`SELECT 1 FROM revoked_certificates WHERE serial_hex = ?`, clean,
	).Scan(&exists)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

// ListRevokedCertificates returns all revoked X.509 certificate serial numbers.
func (s *Store) ListRevokedCertificates(ctx context.Context) ([]RevokedCertRecord, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT serial_hex, reason, revoked_at FROM revoked_certificates ORDER BY revoked_at DESC`,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []RevokedCertRecord
	for rows.Next() {
		var rec RevokedCertRecord
		var revStr string
		if err := rows.Scan(&rec.SerialHex, &rec.Reason, &revStr); err != nil {
			return nil, err
		}
		rec.RevokedAt, _ = parseTime(revStr)
		out = append(out, rec)
	}
	return out, rows.Err()
}

// UpsertAgent registers or refreshes an agent's heartbeat while preventing role spoofing across CNs.
func (s *Store) UpsertAgent(ctx context.Context, agentID, role, hostname, version string, seenAt time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	var existingRole, existingHost, existingVersion string
	err = tx.QueryRowContext(ctx,
		`SELECT role, hostname, version FROM agents WHERE agent_id = ?`, agentID,
	).Scan(&existingRole, &existingHost, &existingVersion)

	ts := formatTime(seenAt)
	if errors.Is(err, sql.ErrNoRows) {
		_, err = tx.ExecContext(ctx,
			`INSERT INTO agents (agent_id, role, hostname, version, registered_at, last_seen_at)
			 VALUES (?, ?, ?, ?, ?, ?)`,
			agentID, role, hostname, version, ts, ts,
		)
		if err != nil {
			return fmt.Errorf("store: insert agent: %w", err)
		}
		return tx.Commit()
	}
	if err != nil {
		return fmt.Errorf("store: query agent: %w", err)
	}
	if existingRole != role {
		return fmt.Errorf("%w: agent %q registered as %q, got %q", ErrAgentRoleConflict, agentID, existingRole, role)
	}
	if hostname == "" {
		hostname = existingHost
	}
	if version == "" {
		version = existingVersion
	}
	_, err = tx.ExecContext(ctx,
		`UPDATE agents SET hostname = ?, version = ?, last_seen_at = ? WHERE agent_id = ?`,
		hostname, version, ts, agentID,
	)
	if err != nil {
		return fmt.Errorf("store: update agent: %w", err)
	}
	return tx.Commit()
}

// ListAgents returns all registered agents ordered by agent_id.
func (s *Store) ListAgents(ctx context.Context) ([]AgentRecord, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT agent_id, role, hostname, version, registered_at, last_seen_at
		 FROM agents ORDER BY agent_id ASC`,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []AgentRecord
	for rows.Next() {
		var rec AgentRecord
		var regStr, seenStr string
		if err := rows.Scan(&rec.AgentID, &rec.Role, &rec.Hostname, &rec.Version, &regStr, &seenStr); err != nil {
			return nil, err
		}
		rec.RegisteredAt, _ = parseTime(regStr)
		rec.LastSeenAt, _ = parseTime(seenStr)
		out = append(out, rec)
	}
	return out, rows.Err()
}

// SaveHostInventory persists the latest HostInventory snapshot for inv.AgentID.
func (s *Store) SaveHostInventory(ctx context.Context, inv protocol.HostInventory) error {
	if err := inv.Validate(); err != nil {
		return err
	}
	raw, err := json.Marshal(inv)
	if err != nil {
		return fmt.Errorf("store: marshal HostInventory: %w", err)
	}
	now := formatTime(time.Now().UTC())
	_, err = s.db.ExecContext(ctx,
		`INSERT INTO host_inventories (agent_id, hostname, collected_at, payload_json, updated_at)
		 VALUES (?, ?, ?, ?, ?)
		 ON CONFLICT(agent_id) DO UPDATE SET
		   hostname     = excluded.hostname,
		   collected_at = excluded.collected_at,
		   payload_json = excluded.payload_json,
		   updated_at   = excluded.updated_at`,
		inv.AgentID, inv.Hostname, formatTime(inv.CollectedAt), string(raw), now,
	)
	if err != nil {
		return fmt.Errorf("store: save HostInventory: %w", err)
	}
	return nil
}

// GetHostInventory retrieves the latest stored HostInventory for agentID.
func (s *Store) GetHostInventory(ctx context.Context, agentID string) (*protocol.HostInventory, error) {
	var raw string
	err := s.db.QueryRowContext(ctx,
		`SELECT payload_json FROM host_inventories WHERE agent_id = ?`, agentID,
	).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	var inv protocol.HostInventory
	if err := json.Unmarshal([]byte(raw), &inv); err != nil {
		return nil, fmt.Errorf("store: unmarshal HostInventory: %w", err)
	}
	return &inv, nil
}

// ListHostInventories returns the latest HostInventory snapshots for all agents.
func (s *Store) ListHostInventories(ctx context.Context) ([]protocol.HostInventory, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT payload_json FROM host_inventories ORDER BY agent_id ASC`,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []protocol.HostInventory
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		var inv protocol.HostInventory
		if err := json.Unmarshal([]byte(raw), &inv); err != nil {
			return nil, err
		}
		out = append(out, inv)
	}
	return out, rows.Err()
}

// UpsertHostPolicy stores or updates administrative exposure policy for policy.AgentID,
// ensuring no ExternalTarget is claimed by two different agents simultaneously.
func (s *Store) UpsertHostPolicy(ctx context.Context, policy protocol.HostExposurePolicy) error {
	if err := policy.Validate(); err != nil {
		return err
	}
	if policy.UpdatedAt.IsZero() {
		policy.UpdatedAt = time.Now().UTC()
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if len(policy.ExternalTargets) > 0 {
		rows, err := tx.QueryContext(ctx,
			`SELECT agent_id, payload_json FROM host_policies WHERE agent_id != ?`,
			policy.AgentID,
		)
		if err != nil {
			return err
		}
		claimed := make(map[string]string)
		for rows.Next() {
			var otherAgent, raw string
			if err := rows.Scan(&otherAgent, &raw); err != nil {
				_ = rows.Close()
				return err
			}
			var otherPol protocol.HostExposurePolicy
			if err := json.Unmarshal([]byte(raw), &otherPol); err == nil {
				for _, t := range otherPol.ExternalTargets {
					claimed[strings.ToLower(strings.TrimSpace(t))] = otherAgent
				}
			}
		}
		_ = rows.Close()

		for _, t := range policy.ExternalTargets {
			norm := strings.ToLower(strings.TrimSpace(t))
			if owner, exists := claimed[norm]; exists {
				return fmt.Errorf("%w: %q already assigned to %q", ErrPolicyTargetConflict, t, owner)
			}
		}
	}

	raw, err := json.Marshal(policy)
	if err != nil {
		return fmt.Errorf("store: marshal HostExposurePolicy: %w", err)
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO host_policies (agent_id, payload_json, updated_at)
		 VALUES (?, ?, ?)
		 ON CONFLICT(agent_id) DO UPDATE SET
		   payload_json = excluded.payload_json,
		   updated_at   = excluded.updated_at`,
		policy.AgentID, string(raw), formatTime(policy.UpdatedAt),
	); err != nil {
		return err
	}
	return tx.Commit()
}

// GetHostPolicy retrieves the configured HostExposurePolicy for agentID.
func (s *Store) GetHostPolicy(ctx context.Context, agentID string) (*protocol.HostExposurePolicy, error) {
	var raw string
	err := s.db.QueryRowContext(ctx,
		`SELECT payload_json FROM host_policies WHERE agent_id = ?`, agentID,
	).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	var pol protocol.HostExposurePolicy
	if err := json.Unmarshal([]byte(raw), &pol); err != nil {
		return nil, err
	}
	return &pol, nil
}

// ListHostPolicies returns all configured HostExposurePolicy records ordered by agent_id.
func (s *Store) ListHostPolicies(ctx context.Context) ([]protocol.HostExposurePolicy, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT payload_json FROM host_policies ORDER BY agent_id ASC`,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []protocol.HostExposurePolicy
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		var pol protocol.HostExposurePolicy
		if err := json.Unmarshal([]byte(raw), &pol); err != nil {
			return nil, err
		}
		out = append(out, pol)
	}
	return out, rows.Err()
}

// EnqueueRemediationTask persists a pre-signed SignedRemediationTask in queued state.
func (s *Store) EnqueueRemediationTask(ctx context.Context, task protocol.SignedRemediationTask) error {
	if err := task.Validate(); err != nil {
		return err
	}
	raw, err := json.Marshal(task)
	if err != nil {
		return fmt.Errorf("store: marshal SignedRemediationTask: %w", err)
	}

	var exists int
	if err := s.db.QueryRowContext(ctx, `SELECT 1 FROM remediation_tasks WHERE task_id = ?`, task.TaskID).Scan(&exists); err == nil {
		return fmt.Errorf("%w: task_id=%q", ErrDuplicateID, task.TaskID)
	}

	_, err = s.db.ExecContext(ctx,
		`INSERT INTO remediation_tasks (task_id, target_agent_id, action, status, payload_json, created_at)
		 VALUES (?, ?, ?, ?, ?, ?)`,
		task.TaskID, task.TargetAgentID, string(task.Action), TaskStateQueued, string(raw), formatTime(time.Now().UTC()),
	)
	if err != nil {
		return fmt.Errorf("store: insert remediation task: %w", err)
	}
	return nil
}

// CountPendingRemediationTasks counts queued tasks awaiting poll by agentID.
func (s *Store) CountPendingRemediationTasks(ctx context.Context, agentID string) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM remediation_tasks WHERE target_agent_id = ? AND status = ?`,
		agentID, TaskStateQueued,
	).Scan(&n)
	return n, err
}

// ClaimRemediationTasks atomically transitions up to limit queued tasks for agentID
// to dispatched state and returns them in FIFO order.
func (s *Store) ClaimRemediationTasks(ctx context.Context, agentID string, limit int, now time.Time) ([]protocol.SignedRemediationTask, error) {
	if limit <= 0 {
		limit = 10
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	rows, err := tx.QueryContext(ctx,
		`SELECT task_id, payload_json FROM remediation_tasks
		 WHERE target_agent_id = ? AND status = ?
		 ORDER BY created_at ASC, task_id ASC LIMIT ?`,
		agentID, TaskStateQueued, limit,
	)
	if err != nil {
		return nil, err
	}
	var ids []string
	var tasks []protocol.SignedRemediationTask
	for rows.Next() {
		var id, raw string
		if err := rows.Scan(&id, &raw); err != nil {
			_ = rows.Close()
			return nil, err
		}
		var task protocol.SignedRemediationTask
		if err := json.Unmarshal([]byte(raw), &task); err != nil {
			_ = rows.Close()
			return nil, err
		}
		ids = append(ids, id)
		tasks = append(tasks, task)
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	ts := formatTime(now)
	for _, id := range ids {
		if _, err := tx.ExecContext(ctx,
			`UPDATE remediation_tasks SET status = ?, dispatched_at = ? WHERE task_id = ?`,
			TaskStateDispatched, ts, id,
		); err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return tasks, nil
}

// CompleteRemediationTask records terminal execution outcome reported by starfort.
// Enforces write-once state transition strictly from TaskStateDispatched -> (succeeded|failed),
// preventing duplicate completions from flooding verification jobs or rewriting history.
func (s *Store) CompleteRemediationTask(ctx context.Context, res protocol.RemediationTaskResult) (*protocol.SignedRemediationTask, error) {
	if err := res.Validate(); err != nil {
		return nil, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	var targetAgent, curStatus, raw string
	err = tx.QueryRowContext(ctx,
		`SELECT target_agent_id, status, payload_json FROM remediation_tasks WHERE task_id = ?`,
		res.TaskID,
	).Scan(&targetAgent, &curStatus, &raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if targetAgent != res.AgentID {
		return nil, fmt.Errorf("%w: task %q bound to %q, reported by %q", ErrTaskOwnership, res.TaskID, targetAgent, res.AgentID)
	}
	if curStatus == TaskStateSucceeded || curStatus == TaskStateFailed {
		return nil, fmt.Errorf("%w: task %q already in %q state", ErrTaskAlreadyCompleted, res.TaskID, curStatus)
	}
	if curStatus != TaskStateDispatched {
		return nil, fmt.Errorf("%w: task %q is in %q state", ErrInvalidTaskState, res.TaskID, curStatus)
	}

	var task protocol.SignedRemediationTask
	if err := json.Unmarshal([]byte(raw), &task); err != nil {
		return nil, err
	}

	_, err = tx.ExecContext(ctx,
		`UPDATE remediation_tasks
		 SET status = ?, result_detail = ?, completed_at = ?
		 WHERE task_id = ? AND status = ?`,
		string(res.Status), res.Detail, formatTime(res.CompletedAt), res.TaskID, TaskStateDispatched,
	)
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return &task, nil
}

// ListRemediationTasks returns all stored remediation task records ordered newest first.
func (s *Store) ListRemediationTasks(ctx context.Context) ([]RemediationTaskRecord, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT status, payload_json, result_detail, created_at, dispatched_at, completed_at
		 FROM remediation_tasks ORDER BY created_at DESC`,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []RemediationTaskRecord
	for rows.Next() {
		var rec RemediationTaskRecord
		var raw, createdStr, dispStr, compStr string
		if err := rows.Scan(&rec.Status, &raw, &rec.ResultDetail, &createdStr, &dispStr, &compStr); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(raw), &rec.Task); err != nil {
			return nil, err
		}
		rec.CreatedAt, _ = parseTime(createdStr)
		if dispStr != "" {
			if t, err := parseTime(dispStr); err == nil {
				rec.DispatchedAt = &t
			}
		}
		if compStr != "" {
			if t, err := parseTime(compStr); err == nil {
				rec.CompletedAt = &t
			}
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

// EnqueuePerimeterJob persists a new PerimeterAuditJob in queued state for sapper agents.
func (s *Store) EnqueuePerimeterJob(ctx context.Context, job protocol.PerimeterAuditJob, triggeredByTaskID string) error {
	if err := job.Validate(); err != nil {
		return err
	}
	raw, err := json.Marshal(job)
	if err != nil {
		return fmt.Errorf("store: marshal PerimeterAuditJob: %w", err)
	}

	var exists int
	if err := s.db.QueryRowContext(ctx, `SELECT 1 FROM perimeter_jobs WHERE job_id = ?`, job.JobID).Scan(&exists); err == nil {
		return fmt.Errorf("%w: job_id=%q", ErrDuplicateID, job.JobID)
	}

	_, err = s.db.ExecContext(ctx,
		`INSERT INTO perimeter_jobs (job_id, target_host, status, triggered_by_task_id, payload_json, created_at)
		 VALUES (?, ?, ?, ?, ?, ?)`,
		job.JobID, job.TargetHost, JobStateQueued, triggeredByTaskID, string(raw), formatTime(job.CreatedAt),
	)
	if err != nil {
		return fmt.Errorf("store: insert perimeter job: %w", err)
	}
	return nil
}

// ClaimPerimeterJobs atomically leases queued (or expired-lease) perimeter audit jobs to
// sapperAgentID while capping concurrent active leases per sapper to prevent queue draining.
func (s *Store) ClaimPerimeterJobs(ctx context.Context, sapperAgentID string, limit int, now time.Time) ([]protocol.PerimeterAuditJob, error) {
	if limit <= 0 || limit > MaxActiveLeasesPerSapper {
		limit = MaxActiveLeasesPerSapper
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	expiryCutoff := formatTime(now.Add(-PerimeterJobLeaseTTL))
	sameAgentReclaimCutoff := formatTime(now.Add(-SameSapperReclaimCooldown))

	// Enforce per-sapper active lease ceiling so a single rogue sapper cannot drain the queue.
	var activeLeases int
	if err := tx.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM perimeter_jobs
		 WHERE status = ? AND leased_by = ? AND leased_at > ?`,
		JobStateLeased, sapperAgentID, expiryCutoff,
	).Scan(&activeLeases); err != nil {
		return nil, err
	}
	remaining := MaxActiveLeasesPerSapper - activeLeases
	if remaining <= 0 {
		return []protocol.PerimeterAuditJob{}, nil
	}
	if limit > remaining {
		limit = remaining
	}

	// Anti-starvation rule:
	// - Fresh queued jobs are eligible immediately.
	// - Expired leases abandoned by a DIFFERENT sapper are eligible after PerimeterJobLeaseTTL (3m).
	// - Expired leases abandoned by THIS SAME sapper are held in cooldown until SameSapperReclaimCooldown (9m),
	//   preventing a fast-polling rogue sapper from repeatedly re-leasing and starving the oldest job.
	rows, err := tx.QueryContext(ctx,
		`SELECT job_id, payload_json FROM perimeter_jobs
		 WHERE status = ?
		    OR (status = ? AND leased_by != ? AND leased_at <= ?)
		    OR (status = ? AND leased_by = ?  AND leased_at <= ?)
		 ORDER BY created_at ASC, job_id ASC LIMIT ?`,
		JobStateQueued,
		JobStateLeased, sapperAgentID, expiryCutoff,
		JobStateLeased, sapperAgentID, sameAgentReclaimCutoff,
		limit,
	)
	if err != nil {
		return nil, err
	}
	var ids []string
	var jobs []protocol.PerimeterAuditJob
	for rows.Next() {
		var id, raw string
		if err := rows.Scan(&id, &raw); err != nil {
			_ = rows.Close()
			return nil, err
		}
		var job protocol.PerimeterAuditJob
		if err := json.Unmarshal([]byte(raw), &job); err != nil {
			_ = rows.Close()
			return nil, err
		}
		ids = append(ids, id)
		jobs = append(jobs, job)
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	ts := formatTime(now)
	for _, id := range ids {
		if _, err := tx.ExecContext(ctx,
			`UPDATE perimeter_jobs SET status = ?, leased_by = ?, leased_at = ? WHERE job_id = ?`,
			JobStateLeased, sapperAgentID, ts, id,
		); err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return jobs, nil
}

// ListPerimeterJobs returns all perimeter jobs ordered newest first.
func (s *Store) ListPerimeterJobs(ctx context.Context) ([]PerimeterJobRecord, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT status, leased_by, triggered_by_task_id, payload_json, created_at, leased_at, completed_at
		 FROM perimeter_jobs ORDER BY created_at DESC`,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []PerimeterJobRecord
	for rows.Next() {
		var rec PerimeterJobRecord
		var raw, createdStr, leasedStr, compStr string
		if err := rows.Scan(&rec.Status, &rec.LeasedBy, &rec.TriggeredByTaskID, &raw, &createdStr, &leasedStr, &compStr); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(raw), &rec.Job); err != nil {
			return nil, err
		}
		rec.CreatedAt, _ = parseTime(createdStr)
		if leasedStr != "" {
			if t, err := parseTime(leasedStr); err == nil {
				rec.LeasedAt = &t
			}
		}
		if compStr != "" {
			if t, err := parseTime(compStr); err == nil {
				rec.CompletedAt = &t
			}
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

// SavePerimeterReport enforces strict job authorization and write-once semantics:
//  1. report.JobID must exist in perimeter_jobs.
//  2. The job must currently be in JobStateLeased (not queued and not already completed).
//  3. The job must be leased to report.AgentID (matching the authenticated sapper CN)
//     with an unexpired lease.
//  4. report.TargetHost must match the job's target_host.
//  5. Reports are write-once (no ON CONFLICT overwrite) and ordered strictly by server receipt sequence.
func (s *Store) SavePerimeterReport(ctx context.Context, report protocol.PerimeterAuditReport, serverNow time.Time) error {
	if err := report.Validate(); err != nil {
		return err
	}
	if serverNow.IsZero() {
		serverNow = time.Now().UTC()
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	var jobTarget, jobStatus, leasedBy, leasedAtStr string
	err = tx.QueryRowContext(ctx,
		`SELECT target_host, status, leased_by, leased_at FROM perimeter_jobs WHERE job_id = ?`,
		report.JobID,
	).Scan(&jobTarget, &jobStatus, &leasedBy, &leasedAtStr)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}

	if jobStatus == JobStateCompleted {
		return fmt.Errorf("%w: job %q", ErrJobAlreadyCompleted, report.JobID)
	}
	if jobStatus != JobStateLeased {
		return fmt.Errorf("%w: job %q is %q", ErrInvalidJobState, report.JobID, jobStatus)
	}
	if leasedBy != report.AgentID {
		return fmt.Errorf("%w: job %q leased to %q, submitted by %q", ErrJobLeaseMismatch, report.JobID, leasedBy, report.AgentID)
	}
	if leasedAt, err := parseTime(leasedAtStr); err == nil {
		if serverNow.Sub(leasedAt) > PerimeterJobLeaseTTL {
			return fmt.Errorf("%w: lease for job %q expired", ErrInvalidJobState, report.JobID)
		}
	}
	if !strings.EqualFold(strings.TrimSpace(jobTarget), strings.TrimSpace(report.TargetHost)) {
		return fmt.Errorf("%w: job target %q vs report target %q", ErrJobTargetMismatch, jobTarget, report.TargetHost)
	}

	// Stamp report with authoritative server receipt time so sapper-supplied future
	// timestamps can never poison ordering or correlation expiry checks.
	report.TargetHost = jobTarget
	report.AuditedAt = serverNow.UTC()

	raw, err := json.Marshal(report)
	if err != nil {
		return fmt.Errorf("store: marshal PerimeterAuditReport: %w", err)
	}

	serverTimeStr := formatTime(serverNow)
	_, err = tx.ExecContext(ctx,
		`INSERT INTO perimeter_reports (job_id, agent_id, target_host, audited_at, payload_json, stored_at)
		 VALUES (?, ?, ?, ?, ?, ?)`,
		report.JobID, report.AgentID, report.TargetHost, serverTimeStr, string(raw), serverTimeStr,
	)
	if err != nil {
		return fmt.Errorf("store: insert perimeter report: %w", err)
	}

	_, err = tx.ExecContext(ctx,
		`UPDATE perimeter_jobs SET status = ?, completed_at = ? WHERE job_id = ? AND status = ?`,
		JobStateCompleted, serverTimeStr, report.JobID, JobStateLeased,
	)
	if err != nil {
		return fmt.Errorf("store: complete perimeter job: %w", err)
	}
	return tx.Commit()
}

// ListLatestPerimeterReports returns the most recent PerimeterAuditReport per target_host
// ordered strictly by server-assigned monotonic report_seq (never by sapper-supplied audited_at).
func (s *Store) ListLatestPerimeterReports(ctx context.Context) ([]protocol.PerimeterAuditReport, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT r.payload_json
		 FROM perimeter_reports r
		 INNER JOIN (
		   SELECT LOWER(target_host) AS norm_target, MAX(report_seq) AS max_seq
		   FROM perimeter_reports
		   GROUP BY LOWER(target_host)
		 ) latest
		 ON r.report_seq = latest.max_seq
		 ORDER BY LOWER(r.target_host) ASC`,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []protocol.PerimeterAuditReport
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		var rep protocol.PerimeterAuditReport
		if err := json.Unmarshal([]byte(raw), &rep); err != nil {
			return nil, err
		}
		out = append(out, rep)
	}
	return out, rows.Err()
}

// UpsertFinding inserts a newly detected SecurityFinding or refreshes an existing one,
// preserving first_seen_at while clearing resolved_at if an issue is active.
func (s *Store) UpsertFinding(ctx context.Context, f protocol.SecurityFinding) error {
	if f.FindingID == "" {
		return errors.New("store: finding_id is required")
	}
	now := time.Now().UTC()
	if f.FirstSeenAt.IsZero() {
		f.FirstSeenAt = now
	}
	if f.LastSeenAt.IsZero() {
		f.LastSeenAt = now
	}
	if f.Status == "" {
		f.Status = protocol.FindingStatusOpen
	}

	resolvedStr := ""
	if f.ResolvedAt != nil && !f.ResolvedAt.IsZero() {
		resolvedStr = formatTime(*f.ResolvedAt)
	}

	_, err := s.db.ExecContext(ctx,
		`INSERT INTO security_findings (
			finding_id, category, rule, severity, status, agent_id, hostname,
			target_host, port, title, description, first_seen_at, last_seen_at,
			resolved_at, last_report_job_id
		 ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT(finding_id) DO UPDATE SET
		   severity           = excluded.severity,
		   status             = excluded.status,
		   agent_id           = excluded.agent_id,
		   hostname           = excluded.hostname,
		   title              = excluded.title,
		   description        = excluded.description,
		   last_seen_at       = excluded.last_seen_at,
		   resolved_at        = excluded.resolved_at,
		   last_report_job_id = excluded.last_report_job_id`,
		f.FindingID,
		string(f.Category),
		f.Rule,
		string(f.Severity),
		string(f.Status),
		f.AgentID,
		f.Hostname,
		f.TargetHost,
		int(f.Port),
		f.Title,
		f.Description,
		formatTime(f.FirstSeenAt),
		formatTime(f.LastSeenAt),
		resolvedStr,
		f.LastReportID,
	)
	if err != nil {
		return fmt.Errorf("store: upsert finding %q: %w", f.FindingID, err)
	}
	return nil
}

// ResolveFinding marks an open SecurityFinding as resolved if it exists and is currently open.
func (s *Store) ResolveFinding(ctx context.Context, findingID string, resolvedAt time.Time, reportJobID string) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE security_findings
		 SET status = ?, resolved_at = ?, last_report_job_id = CASE WHEN ? != '' THEN ? ELSE last_report_job_id END
		 WHERE finding_id = ? AND status = ?`,
		string(protocol.FindingStatusResolved),
		formatTime(resolvedAt),
		reportJobID,
		reportJobID,
		findingID,
		string(protocol.FindingStatusOpen),
	)
	return err
}

// ListFindings returns correlated SecurityFinding records, optionally filtered by status ("open" or "resolved").
func (s *Store) ListFindings(ctx context.Context, statusFilter string) ([]protocol.SecurityFinding, error) {
	query := `SELECT finding_id, category, rule, severity, status, agent_id, hostname,
	                 target_host, port, title, description, first_seen_at, last_seen_at,
	                 resolved_at, last_report_job_id
	          FROM security_findings`
	var args []any
	if statusFilter != "" {
		query += ` WHERE status = ?`
		args = append(args, statusFilter)
	}
	query += ` ORDER BY status ASC, last_seen_at DESC, finding_id ASC`

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []protocol.SecurityFinding
	for rows.Next() {
		var f protocol.SecurityFinding
		var cat, sev, st, firstStr, lastStr, resStr string
		var port int
		if err := rows.Scan(
			&f.FindingID, &cat, &f.Rule, &sev, &st, &f.AgentID, &f.Hostname,
			&f.TargetHost, &port, &f.Title, &f.Description, &firstStr, &lastStr,
			&resStr, &f.LastReportID,
		); err != nil {
			return nil, err
		}
		f.Category = protocol.FindingCategory(cat)
		f.Severity = protocol.FindingSeverity(sev)
		f.Status = protocol.FindingStatus(st)
		f.Port = uint16(port)
		f.FirstSeenAt, _ = parseTime(firstStr)
		f.LastSeenAt, _ = parseTime(lastStr)
		if resStr != "" {
			if t, err := parseTime(resStr); err == nil {
				f.ResolvedAt = &t
			}
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

func formatTime(t time.Time) string {
	return t.UTC().Format(time.RFC3339Nano)
}

func parseTime(s string) (time.Time, error) {
	return time.Parse(time.RFC3339Nano, s)
}
