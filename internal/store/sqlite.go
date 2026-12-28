// Package store implements SQLite-backed persistence for vauban-server using
// the pure-Go modernc.org/sqlite driver.
package store

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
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

	ErrEnrollmentTokenInvalid   = errors.New("store: enrollment token is invalid")
	ErrEnrollmentTokenExpired   = errors.New("store: enrollment token has expired")
	ErrEnrollmentTokenRevoked   = errors.New("store: enrollment token has been revoked")
	ErrEnrollmentTokenExhausted = errors.New("store: enrollment token maximum uses reached")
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

// WebhookRecord pairs a redacted AlertWebhook with its internal HMAC signing secret
// strictly for outbound webhook dispatchers.
type WebhookRecord struct {
	Webhook protocol.AlertWebhook
	Secret  string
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

CREATE TABLE IF NOT EXISTS audit_schedules (
	schedule_id         TEXT PRIMARY KEY,
	agent_id            TEXT NOT NULL DEFAULT '',
	sync_from_inventory INTEGER NOT NULL DEFAULT 0,
	target_host         TEXT NOT NULL,
	ports_json          TEXT NOT NULL,
	interval_seconds    INTEGER NOT NULL,
	check_tls           INTEGER NOT NULL DEFAULT 0,
	check_http_headers  INTEGER NOT NULL DEFAULT 0,
	check_http_paths    INTEGER NOT NULL DEFAULT 0,
	check_ssh           INTEGER NOT NULL DEFAULT 0,
	enabled             INTEGER NOT NULL DEFAULT 1,
	last_run_at         TEXT NOT NULL DEFAULT '',
	next_run_at         TEXT NOT NULL DEFAULT '',
	created_at          TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_schedules_due
	ON audit_schedules(enabled, next_run_at);

CREATE TABLE IF NOT EXISTS alert_webhooks (
	webhook_id   TEXT PRIMARY KEY,
	name         TEXT NOT NULL,
	url          TEXT NOT NULL,
	secret       TEXT NOT NULL DEFAULT '',
	events_json  TEXT NOT NULL,
	enabled      INTEGER NOT NULL DEFAULT 1,
	last_status  TEXT NOT NULL DEFAULT '',
	last_sent_at TEXT NOT NULL DEFAULT '',
	created_at   TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS purple_campaigns (
	campaign_id  TEXT PRIMARY KEY,
	name         TEXT NOT NULL,
	template     TEXT NOT NULL,
	target_host  TEXT NOT NULL,
	agent_id     TEXT NOT NULL DEFAULT '',
	ports_json   TEXT NOT NULL DEFAULT '[]',
	job_id       TEXT NOT NULL DEFAULT '',
	status       TEXT NOT NULL,
	score        INTEGER NOT NULL DEFAULT 0,
	checks_json  TEXT NOT NULL DEFAULT '[]',
	started_at   TEXT NOT NULL,
	completed_at TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_purple_campaigns_job_status
	ON purple_campaigns(job_id, status);

CREATE TABLE IF NOT EXISTS enrollment_tokens (
	token_id              TEXT PRIMARY KEY,
	token_hash            TEXT UNIQUE NOT NULL,
	role                  TEXT NOT NULL,
	platform              TEXT NOT NULL,
	agent_id_prefix       TEXT NOT NULL DEFAULT '',
	cluster_name          TEXT NOT NULL DEFAULT '',
	read_only             INTEGER NOT NULL DEFAULT 1,
	allowed_services_json TEXT NOT NULL DEFAULT '[]',
	allowed_packages_json TEXT NOT NULL DEFAULT '[]',
	allowed_fw_ports_json TEXT NOT NULL DEFAULT '[]',
	allowed_k8s_ns_json   TEXT NOT NULL DEFAULT '[]',
	external_target       TEXT NOT NULL DEFAULT '',
	intended_ports_json   TEXT NOT NULL DEFAULT '[]',
	max_uses              INTEGER NOT NULL DEFAULT 1,
	uses                  INTEGER NOT NULL DEFAULT 0,
	expires_at            TEXT NOT NULL,
	revoked               INTEGER NOT NULL DEFAULT 0,
	created_at            TEXT NOT NULL
);
`
	if _, err := s.db.ExecContext(ctx, schema); err != nil {
		return fmt.Errorf("store: migrate schema: %w", err)
	}
	if err := s.migrateAuditSchedulesSchema(ctx); err != nil {
		return err
	}
	return nil
}

func (s *Store) migrateAuditSchedulesSchema(ctx context.Context) error {
	rows, err := s.db.QueryContext(ctx, `PRAGMA table_info(audit_schedules)`)
	if err != nil {
		return fmt.Errorf("store: inspect audit_schedules schema: %w", err)
	}
	var hasAgentID, hasSyncFromInv bool
	for rows.Next() {
		var cid int
		var name, colType string
		var notNull int
		var dflt sql.NullString
		var pk int
		if err := rows.Scan(&cid, &name, &colType, &notNull, &dflt, &pk); err != nil {
			_ = rows.Close()
			return fmt.Errorf("store: scan audit_schedules column info: %w", err)
		}
		switch name {
		case "agent_id":
			hasAgentID = true
		case "sync_from_inventory":
			hasSyncFromInv = true
		}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	_ = rows.Close()

	if !hasAgentID {
		if _, err := s.db.ExecContext(ctx, `ALTER TABLE audit_schedules ADD COLUMN agent_id TEXT NOT NULL DEFAULT ''`); err != nil {
			return fmt.Errorf("store: add audit_schedules.agent_id: %w", err)
		}
	}
	if !hasSyncFromInv {
		if _, err := s.db.ExecContext(ctx, `ALTER TABLE audit_schedules ADD COLUMN sync_from_inventory INTEGER NOT NULL DEFAULT 0`); err != nil {
			return fmt.Errorf("store: add audit_schedules.sync_from_inventory: %w", err)
		}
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

// ListLatestPerimeterReports returns a merged per-port latest PerimeterAuditReport per target_host
// ordered strictly by server-assigned monotonic report_seq (never by sapper-supplied audited_at).
// Partial re-checks update only the ports they probed while preserving prior port observations.
func (s *Store) ListLatestPerimeterReports(ctx context.Context) ([]protocol.PerimeterAuditReport, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT payload_json FROM perimeter_reports ORDER BY report_seq ASC`,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	grouped := make(map[string][]protocol.PerimeterAuditReport)
	var keys []string
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		var rep protocol.PerimeterAuditReport
		if err := json.Unmarshal([]byte(raw), &rep); err != nil {
			return nil, err
		}
		norm := strings.ToLower(strings.TrimSpace(rep.TargetHost))
		if _, exists := grouped[norm]; !exists {
			keys = append(keys, norm)
		}
		grouped[norm] = append(grouped[norm], rep)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	slices.Sort(keys)
	out := make([]protocol.PerimeterAuditReport, 0, len(keys))
	for _, k := range keys {
		out = append(out, mergePerimeterReports(grouped[k]))
	}
	return out, nil
}

func mergePerimeterReports(reports []protocol.PerimeterAuditReport) protocol.PerimeterAuditReport {
	if len(reports) == 0 {
		return protocol.PerimeterAuditReport{}
	}
	latest := reports[len(reports)-1]
	merged := protocol.PerimeterAuditReport{
		JobID:             latest.JobID,
		AgentID:           latest.AgentID,
		TargetHost:        latest.TargetHost,
		OwnershipVerified: latest.OwnershipVerified,
		AuditedAt:         latest.AuditedAt,
	}

	portMap := make(map[uint16]protocol.PortReachability)
	tlsMap := make(map[uint16]protocol.TLSCertificateMetadata)
	httpMap := make(map[uint16]protocol.HTTPSecurityHeaderFindings)
	sshMap := make(map[uint16]protocol.SSHBannerMetadata)

	for _, rep := range reports {
		for _, pr := range rep.PortResults {
			portMap[pr.Port] = pr
			if !pr.Reachable {
				delete(tlsMap, pr.Port)
				delete(httpMap, pr.Port)
				delete(sshMap, pr.Port)
			}
		}
		for _, tf := range rep.TLSFindings {
			tlsMap[tf.Port] = tf
		}
		for _, hf := range rep.HTTPFindings {
			httpMap[hf.Port] = hf
		}
		for _, sf := range rep.SSHFindings {
			sshMap[sf.Port] = sf
		}
	}

	merged.PortResults = make([]protocol.PortReachability, 0, len(portMap))
	for _, pr := range portMap {
		merged.PortResults = append(merged.PortResults, pr)
	}
	slices.SortFunc(merged.PortResults, func(a, b protocol.PortReachability) int {
		return cmp.Compare(a.Port, b.Port)
	})

	if len(tlsMap) > 0 {
		merged.TLSFindings = make([]protocol.TLSCertificateMetadata, 0, len(tlsMap))
		for _, tf := range tlsMap {
			merged.TLSFindings = append(merged.TLSFindings, tf)
		}
		slices.SortFunc(merged.TLSFindings, func(a, b protocol.TLSCertificateMetadata) int {
			return cmp.Compare(a.Port, b.Port)
		})
	}

	if len(httpMap) > 0 {
		merged.HTTPFindings = make([]protocol.HTTPSecurityHeaderFindings, 0, len(httpMap))
		for _, hf := range httpMap {
			merged.HTTPFindings = append(merged.HTTPFindings, hf)
		}
		slices.SortFunc(merged.HTTPFindings, func(a, b protocol.HTTPSecurityHeaderFindings) int {
			return cmp.Compare(a.Port, b.Port)
		})
	}

	if len(sshMap) > 0 {
		merged.SSHFindings = make([]protocol.SSHBannerMetadata, 0, len(sshMap))
		for _, sf := range sshMap {
			merged.SSHFindings = append(merged.SSHFindings, sf)
		}
		slices.SortFunc(merged.SSHFindings, func(a, b protocol.SSHBannerMetadata) int {
			return cmp.Compare(a.Port, b.Port)
		})
	}

	return merged
}

// ListPerimeterReportHistory returns raw submitted PerimeterAuditReports ordered newest-first
// (by report_seq DESC), optionally filtered by targetHost (default limit 50, max 200).
func (s *Store) ListPerimeterReportHistory(ctx context.Context, targetHost string, limit int) ([]protocol.PerimeterAuditReport, error) {
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}

	trimmedTarget := strings.TrimSpace(targetHost)
	var (
		rows *sql.Rows
		err  error
	)
	if trimmedTarget != "" {
		rows, err = s.db.QueryContext(ctx,
			`SELECT payload_json FROM perimeter_reports
			 WHERE LOWER(target_host) = LOWER(?)
			 ORDER BY report_seq DESC LIMIT ?`,
			trimmedTarget, limit,
		)
	} else {
		rows, err = s.db.QueryContext(ctx,
			`SELECT payload_json FROM perimeter_reports
			 ORDER BY report_seq DESC LIMIT ?`,
			limit,
		)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []protocol.PerimeterAuditReport{}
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
	_, err := s.UpsertFindingWithTransition(ctx, f)
	return err
}

// UpsertFindingWithTransition persists f and reports whether the finding transitioned
// into the open state (i.e., did not previously exist or was previously resolved).
func (s *Store) UpsertFindingWithTransition(ctx context.Context, f protocol.SecurityFinding) (bool, error) {
	if f.FindingID == "" {
		return false, errors.New("store: finding_id is required")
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

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback() }()

	var prevStatus string
	err = tx.QueryRowContext(ctx,
		`SELECT status FROM security_findings WHERE finding_id = ?`, f.FindingID,
	).Scan(&prevStatus)
	existed := true
	if errors.Is(err, sql.ErrNoRows) {
		existed = false
	} else if err != nil {
		return false, err
	}

	_, err = tx.ExecContext(ctx,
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
		   target_host        = excluded.target_host,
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
		return false, fmt.Errorf("store: upsert finding %q: %w", f.FindingID, err)
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}

	newlyOpened := f.Status == protocol.FindingStatusOpen && (!existed || prevStatus != string(protocol.FindingStatusOpen))
	return newlyOpened, nil
}

// ResolveFinding marks an open SecurityFinding as resolved if it exists and is currently open.
func (s *Store) ResolveFinding(ctx context.Context, findingID string, resolvedAt time.Time, reportJobID string) error {
	_, _, err := s.ResolveFindingWithTransition(ctx, findingID, resolvedAt, reportJobID)
	return err
}

// ResolveFindingWithTransition marks an open SecurityFinding as resolved and returns
// the updated finding alongside newlyResolved=true iff it transitioned from open -> resolved.
func (s *Store) ResolveFindingWithTransition(
	ctx context.Context,
	findingID string,
	resolvedAt time.Time,
	reportJobID string,
) (*protocol.SecurityFinding, bool, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, false, err
	}
	defer func() { _ = tx.Rollback() }()

	var f protocol.SecurityFinding
	var cat, sev, st, firstStr, lastStr, resStr string
	var port int
	err = tx.QueryRowContext(ctx,
		`SELECT finding_id, category, rule, severity, status, agent_id, hostname,
		        target_host, port, title, description, first_seen_at, last_seen_at,
		        resolved_at, last_report_job_id
		 FROM security_findings
		 WHERE finding_id = ? AND status = ?`,
		findingID, string(protocol.FindingStatusOpen),
	).Scan(
		&f.FindingID, &cat, &f.Rule, &sev, &st, &f.AgentID, &f.Hostname,
		&f.TargetHost, &port, &f.Title, &f.Description, &firstStr, &lastStr,
		&resStr, &f.LastReportID,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}

	resTimeUTC := resolvedAt.UTC()
	_, err = tx.ExecContext(ctx,
		`UPDATE security_findings
		 SET status = ?, resolved_at = ?, last_report_job_id = CASE WHEN ? != '' THEN ? ELSE last_report_job_id END
		 WHERE finding_id = ? AND status = ?`,
		string(protocol.FindingStatusResolved),
		formatTime(resTimeUTC),
		reportJobID,
		reportJobID,
		findingID,
		string(protocol.FindingStatusOpen),
	)
	if err != nil {
		return nil, false, err
	}
	if err := tx.Commit(); err != nil {
		return nil, false, err
	}

	f.Category = protocol.FindingCategory(cat)
	f.Severity = protocol.FindingSeverity(sev)
	f.Status = protocol.FindingStatusResolved
	f.Port = uint16(port)
	f.FirstSeenAt, _ = parseTime(firstStr)
	f.LastSeenAt, _ = parseTime(lastStr)
	f.ResolvedAt = &resTimeUTC
	if reportJobID != "" {
		f.LastReportID = reportJobID
	}
	return &f, true, nil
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

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// --- Audit Schedules ---

// UpsertAuditSchedule inserts or updates a recurring AuditSchedule.
func (s *Store) UpsertAuditSchedule(ctx context.Context, sched protocol.AuditSchedule) error {
	if err := sched.Validate(); err != nil {
		return err
	}
	ports := sched.Ports
	if ports == nil {
		ports = []uint16{}
	}
	portsJSON, err := json.Marshal(ports)
	if err != nil {
		return fmt.Errorf("store: marshal schedule ports: %w", err)
	}
	lastRunStr := ""
	if sched.LastRunAt != nil && !sched.LastRunAt.IsZero() {
		lastRunStr = formatTime(*sched.LastRunAt)
	}
	nextRunStr := ""
	if sched.NextRunAt != nil && !sched.NextRunAt.IsZero() {
		nextRunStr = formatTime(*sched.NextRunAt)
	}

	_, err = s.db.ExecContext(ctx,
		`INSERT INTO audit_schedules (
			schedule_id, agent_id, sync_from_inventory, target_host, ports_json, interval_seconds,
			check_tls, check_http_headers, check_http_paths, check_ssh,
			enabled, last_run_at, next_run_at, created_at
		 ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT(schedule_id) DO UPDATE SET
		   agent_id            = excluded.agent_id,
		   sync_from_inventory = excluded.sync_from_inventory,
		   target_host         = excluded.target_host,
		   ports_json          = excluded.ports_json,
		   interval_seconds    = excluded.interval_seconds,
		   check_tls           = excluded.check_tls,
		   check_http_headers  = excluded.check_http_headers,
		   check_http_paths    = excluded.check_http_paths,
		   check_ssh           = excluded.check_ssh,
		   enabled             = excluded.enabled,
		   last_run_at         = excluded.last_run_at,
		   next_run_at         = excluded.next_run_at`,
		sched.ScheduleID,
		sched.AgentID,
		boolToInt(sched.SyncFromInventory),
		sched.TargetHost,
		string(portsJSON),
		sched.IntervalSeconds,
		boolToInt(sched.CheckTLS),
		boolToInt(sched.CheckHTTPHeaders),
		boolToInt(sched.CheckHTTPPaths),
		boolToInt(sched.CheckSSH),
		boolToInt(sched.Enabled),
		lastRunStr,
		nextRunStr,
		formatTime(sched.CreatedAt),
	)
	if err != nil {
		return fmt.Errorf("store: upsert audit schedule %q: %w", sched.ScheduleID, err)
	}
	return nil
}

// GetAuditSchedule retrieves a single AuditSchedule by scheduleID.
func (s *Store) GetAuditSchedule(ctx context.Context, scheduleID string) (*protocol.AuditSchedule, error) {
	row := s.db.QueryRowContext(ctx,
		`SELECT schedule_id, agent_id, sync_from_inventory, target_host, ports_json, interval_seconds,
		        check_tls, check_http_headers, check_http_paths, check_ssh,
		        enabled, last_run_at, next_run_at, created_at
		 FROM audit_schedules WHERE schedule_id = ?`,
		scheduleID,
	)
	sched, err := scanAuditSchedule(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &sched, nil
}

// ListAuditSchedules returns all stored AuditSchedules ordered newest first.
func (s *Store) ListAuditSchedules(ctx context.Context) ([]protocol.AuditSchedule, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT schedule_id, agent_id, sync_from_inventory, target_host, ports_json, interval_seconds,
		        check_tls, check_http_headers, check_http_paths, check_ssh,
		        enabled, last_run_at, next_run_at, created_at
		 FROM audit_schedules ORDER BY created_at DESC, schedule_id ASC`,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []protocol.AuditSchedule{}
	for rows.Next() {
		sched, err := scanAuditSchedule(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, sched)
	}
	return out, rows.Err()
}

// ListDueAuditSchedules returns all enabled AuditSchedules whose NextRunAt is nil, zero, or <= now.
// Comparisons use parsed time.Time values in Go rather than raw RFC3339Nano string ordering
// (where '.' < 'Z' can invert fractional-second vs whole-second timestamps).
func (s *Store) ListDueAuditSchedules(ctx context.Context, now time.Time) ([]protocol.AuditSchedule, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT schedule_id, agent_id, sync_from_inventory, target_host, ports_json, interval_seconds,
		        check_tls, check_http_headers, check_http_paths, check_ssh,
		        enabled, last_run_at, next_run_at, created_at
		 FROM audit_schedules WHERE enabled = 1 ORDER BY created_at ASC, schedule_id ASC`,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	nowUTC := now.UTC()
	out := []protocol.AuditSchedule{}
	for rows.Next() {
		sched, err := scanAuditSchedule(rows)
		if err != nil {
			return nil, err
		}
		if sched.NextRunAt == nil || sched.NextRunAt.IsZero() || !sched.NextRunAt.After(nowUTC) {
			out = append(out, sched)
		}
	}
	return out, rows.Err()
}

// DeleteAuditSchedule deletes scheduleID or returns ErrNotFound if absent.
func (s *Store) DeleteAuditSchedule(ctx context.Context, scheduleID string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM audit_schedules WHERE schedule_id = ?`, scheduleID)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanAuditSchedule(sc rowScanner) (protocol.AuditSchedule, error) {
	var sched protocol.AuditSchedule
	var portsRaw, lastStr, nextStr, createdStr string
	var syncFromInv, chkTLS, chkHTTP, chkPaths, chkSSH, enabled int
	if err := sc.Scan(
		&sched.ScheduleID,
		&sched.AgentID,
		&syncFromInv,
		&sched.TargetHost,
		&portsRaw,
		&sched.IntervalSeconds,
		&chkTLS,
		&chkHTTP,
		&chkPaths,
		&chkSSH,
		&enabled,
		&lastStr,
		&nextStr,
		&createdStr,
	); err != nil {
		return protocol.AuditSchedule{}, err
	}
	if err := json.Unmarshal([]byte(portsRaw), &sched.Ports); err != nil {
		return protocol.AuditSchedule{}, fmt.Errorf("store: unmarshal schedule ports: %w", err)
	}
	if sched.Ports == nil {
		sched.Ports = []uint16{}
	}
	sched.SyncFromInventory = syncFromInv != 0
	sched.CheckTLS = chkTLS != 0
	sched.CheckHTTPHeaders = chkHTTP != 0
	sched.CheckHTTPPaths = chkPaths != 0
	sched.CheckSSH = chkSSH != 0
	sched.Enabled = enabled != 0
	sched.CreatedAt, _ = parseTime(createdStr)
	if lastStr != "" {
		if t, err := parseTime(lastStr); err == nil {
			sched.LastRunAt = &t
		}
	}
	if nextStr != "" {
		if t, err := parseTime(nextStr); err == nil {
			sched.NextRunAt = &t
		}
	}
	return sched, nil
}

// --- Alert Webhooks ---

// UpsertAlertWebhook inserts or updates an AlertWebhook, storing Secret internally.
func (s *Store) UpsertAlertWebhook(ctx context.Context, wh protocol.AlertWebhook) error {
	if err := wh.Validate(); err != nil {
		return err
	}
	eventsJSON, err := json.Marshal(wh.Events)
	if err != nil {
		return fmt.Errorf("store: marshal webhook events: %w", err)
	}
	lastSentStr := ""
	if wh.LastSentAt != nil && !wh.LastSentAt.IsZero() {
		lastSentStr = formatTime(*wh.LastSentAt)
	}

	_, err = s.db.ExecContext(ctx,
		`INSERT INTO alert_webhooks (
			webhook_id, name, url, secret, events_json, enabled, last_status, last_sent_at, created_at
		 ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT(webhook_id) DO UPDATE SET
		   name         = excluded.name,
		   url          = excluded.url,
		   secret       = excluded.secret,
		   events_json  = excluded.events_json,
		   enabled      = excluded.enabled,
		   last_status  = excluded.last_status,
		   last_sent_at = excluded.last_sent_at`,
		wh.WebhookID,
		wh.Name,
		wh.URL,
		wh.Secret,
		string(eventsJSON),
		boolToInt(wh.Enabled),
		wh.LastStatus,
		lastSentStr,
		formatTime(wh.CreatedAt),
	)
	if err != nil {
		return fmt.Errorf("store: upsert alert webhook %q: %w", wh.WebhookID, err)
	}
	return nil
}

// GetAlertWebhook returns a redacted AlertWebhook (Secret is never populated; HasSecret reflects storage).
func (s *Store) GetAlertWebhook(ctx context.Context, webhookID string) (*protocol.AlertWebhook, error) {
	row := s.db.QueryRowContext(ctx,
		`SELECT webhook_id, name, url, secret, events_json, enabled, last_status, last_sent_at, created_at
		 FROM alert_webhooks WHERE webhook_id = ?`,
		webhookID,
	)
	rec, err := scanWebhookRecord(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &rec.Webhook, nil
}

// GetAlertWebhookSecret returns the raw HMAC secret configured for webhookID (strictly for server-side signing).
func (s *Store) GetAlertWebhookSecret(ctx context.Context, webhookID string) (string, error) {
	var secret string
	err := s.db.QueryRowContext(ctx,
		`SELECT secret FROM alert_webhooks WHERE webhook_id = ?`,
		webhookID,
	).Scan(&secret)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", err
	}
	return secret, nil
}

// ListAlertWebhooks returns all AlertWebhooks ordered newest first with Secret redacted.
func (s *Store) ListAlertWebhooks(ctx context.Context) ([]protocol.AlertWebhook, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT webhook_id, name, url, secret, events_json, enabled, last_status, last_sent_at, created_at
		 FROM alert_webhooks ORDER BY created_at DESC, webhook_id ASC`,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []protocol.AlertWebhook{}
	for rows.Next() {
		rec, err := scanWebhookRecord(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, rec.Webhook)
	}
	return out, rows.Err()
}

// ListEnabledWebhookRecords returns enabled webhooks paired with their signing secrets for the dispatcher.
func (s *Store) ListEnabledWebhookRecords(ctx context.Context) ([]WebhookRecord, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT webhook_id, name, url, secret, events_json, enabled, last_status, last_sent_at, created_at
		 FROM alert_webhooks WHERE enabled = 1 ORDER BY created_at ASC, webhook_id ASC`,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []WebhookRecord{}
	for rows.Next() {
		rec, err := scanWebhookRecord(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

// DeleteAlertWebhook removes webhookID or returns ErrNotFound if absent.
func (s *Store) DeleteAlertWebhook(ctx context.Context, webhookID string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM alert_webhooks WHERE webhook_id = ?`, webhookID)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// UpdateAlertWebhookStatus records the most recent HTTP delivery outcome for webhookID.
func (s *Store) UpdateAlertWebhookStatus(ctx context.Context, webhookID, lastStatus string, lastSentAt time.Time) error {
	if len(lastStatus) > 256 {
		lastStatus = lastStatus[:256]
	}
	res, err := s.db.ExecContext(ctx,
		`UPDATE alert_webhooks SET last_status = ?, last_sent_at = ? WHERE webhook_id = ?`,
		lastStatus, formatTime(lastSentAt), webhookID,
	)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func scanWebhookRecord(sc rowScanner) (WebhookRecord, error) {
	var wh protocol.AlertWebhook
	var secret, eventsRaw, lastSentStr, createdStr string
	var enabled int
	if err := sc.Scan(
		&wh.WebhookID,
		&wh.Name,
		&wh.URL,
		&secret,
		&eventsRaw,
		&enabled,
		&wh.LastStatus,
		&lastSentStr,
		&createdStr,
	); err != nil {
		return WebhookRecord{}, err
	}
	if err := json.Unmarshal([]byte(eventsRaw), &wh.Events); err != nil {
		return WebhookRecord{}, fmt.Errorf("store: unmarshal webhook events: %w", err)
	}
	wh.Secret = "" // Never populate Secret on returned AlertWebhook structs
	wh.HasSecret = secret != ""
	wh.Enabled = enabled != 0
	wh.CreatedAt, _ = parseTime(createdStr)
	if lastSentStr != "" {
		if t, err := parseTime(lastSentStr); err == nil {
			wh.LastSentAt = &t
		}
	}
	return WebhookRecord{
		Webhook: wh,
		Secret:  secret,
	}, nil
}

// --- Purple Team Campaigns ---

// InsertPurpleCampaign persists a new PurpleCampaign record.
func (s *Store) InsertPurpleCampaign(ctx context.Context, c protocol.PurpleCampaign) error {
	if !protocol.IsValidIdentifier(c.CampaignID) {
		return fmt.Errorf("%w: campaign_id=%q", protocol.ErrInvalidIdentifier, c.CampaignID)
	}
	if !c.Template.IsValid() {
		return fmt.Errorf("store: invalid campaign template %q", c.Template)
	}
	var exists int
	if err := s.db.QueryRowContext(ctx, `SELECT 1 FROM purple_campaigns WHERE campaign_id = ?`, c.CampaignID).Scan(&exists); err == nil {
		return fmt.Errorf("%w: campaign_id=%q", ErrDuplicateID, c.CampaignID)
	}

	ports := c.Ports
	if ports == nil {
		ports = []uint16{}
	}
	portsJSON, err := json.Marshal(ports)
	if err != nil {
		return fmt.Errorf("store: marshal campaign ports: %w", err)
	}
	checks := c.Checks
	if checks == nil {
		checks = []protocol.CampaignCheckItem{}
	}
	checksJSON, err := json.Marshal(checks)
	if err != nil {
		return fmt.Errorf("store: marshal campaign checks: %w", err)
	}
	compStr := ""
	if c.CompletedAt != nil && !c.CompletedAt.IsZero() {
		compStr = formatTime(*c.CompletedAt)
	}

	_, err = s.db.ExecContext(ctx,
		`INSERT INTO purple_campaigns (
			campaign_id, name, template, target_host, agent_id, ports_json,
			job_id, status, score, checks_json, started_at, completed_at
		 ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		c.CampaignID,
		c.Name,
		string(c.Template),
		c.TargetHost,
		c.AgentID,
		string(portsJSON),
		c.JobID,
		c.Status,
		c.Score,
		string(checksJSON),
		formatTime(c.StartedAt),
		compStr,
	)
	if err != nil {
		return fmt.Errorf("store: insert purple campaign %q: %w", c.CampaignID, err)
	}
	return nil
}

// GetPurpleCampaign retrieves a PurpleCampaign by campaignID.
func (s *Store) GetPurpleCampaign(ctx context.Context, campaignID string) (*protocol.PurpleCampaign, error) {
	row := s.db.QueryRowContext(ctx,
		`SELECT campaign_id, name, template, target_host, agent_id, ports_json,
		        job_id, status, score, checks_json, started_at, completed_at
		 FROM purple_campaigns WHERE campaign_id = ?`,
		campaignID,
	)
	c, err := scanPurpleCampaign(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &c, nil
}

// ListPurpleCampaigns returns all PurpleCampaigns ordered newest first.
func (s *Store) ListPurpleCampaigns(ctx context.Context) ([]protocol.PurpleCampaign, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT campaign_id, name, template, target_host, agent_id, ports_json,
		        job_id, status, score, checks_json, started_at, completed_at
		 FROM purple_campaigns ORDER BY started_at DESC, campaign_id DESC`,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []protocol.PurpleCampaign{}
	for rows.Next() {
		c, err := scanPurpleCampaign(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// UpdatePurpleCampaign updates status, score, checks, and completion timestamp of an existing PurpleCampaign.
func (s *Store) UpdatePurpleCampaign(ctx context.Context, c protocol.PurpleCampaign) error {
	ports := c.Ports
	if ports == nil {
		ports = []uint16{}
	}
	portsJSON, err := json.Marshal(ports)
	if err != nil {
		return fmt.Errorf("store: marshal campaign ports: %w", err)
	}
	checks := c.Checks
	if checks == nil {
		checks = []protocol.CampaignCheckItem{}
	}
	checksJSON, err := json.Marshal(checks)
	if err != nil {
		return fmt.Errorf("store: marshal campaign checks: %w", err)
	}
	compStr := ""
	if c.CompletedAt != nil && !c.CompletedAt.IsZero() {
		compStr = formatTime(*c.CompletedAt)
	}

	res, err := s.db.ExecContext(ctx,
		`UPDATE purple_campaigns
		 SET name = ?, template = ?, target_host = ?, agent_id = ?, ports_json = ?,
		     job_id = ?, status = ?, score = ?, checks_json = ?, completed_at = ?
		 WHERE campaign_id = ?`,
		c.Name,
		string(c.Template),
		c.TargetHost,
		c.AgentID,
		string(portsJSON),
		c.JobID,
		c.Status,
		c.Score,
		string(checksJSON),
		compStr,
		c.CampaignID,
	)
	if err != nil {
		return fmt.Errorf("store: update purple campaign %q: %w", c.CampaignID, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// FindRunningCampaignsByJobID returns all PurpleCampaigns currently in "running" state linked to jobID.
func (s *Store) FindRunningCampaignsByJobID(ctx context.Context, jobID string) ([]protocol.PurpleCampaign, error) {
	if strings.TrimSpace(jobID) == "" {
		return []protocol.PurpleCampaign{}, nil
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT campaign_id, name, template, target_host, agent_id, ports_json,
		        job_id, status, score, checks_json, started_at, completed_at
		 FROM purple_campaigns WHERE job_id = ? AND status = 'running'
		 ORDER BY started_at ASC, campaign_id ASC`,
		jobID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []protocol.PurpleCampaign{}
	for rows.Next() {
		c, err := scanPurpleCampaign(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func scanPurpleCampaign(sc rowScanner) (protocol.PurpleCampaign, error) {
	var c protocol.PurpleCampaign
	var tmpl, portsRaw, checksRaw, startStr, compStr string
	if err := sc.Scan(
		&c.CampaignID,
		&c.Name,
		&tmpl,
		&c.TargetHost,
		&c.AgentID,
		&portsRaw,
		&c.JobID,
		&c.Status,
		&c.Score,
		&checksRaw,
		&startStr,
		&compStr,
	); err != nil {
		return protocol.PurpleCampaign{}, err
	}
	c.Template = protocol.CampaignTemplate(tmpl)
	if portsRaw != "" {
		if err := json.Unmarshal([]byte(portsRaw), &c.Ports); err != nil {
			return protocol.PurpleCampaign{}, fmt.Errorf("store: unmarshal campaign ports: %w", err)
		}
	}
	if checksRaw != "" {
		if err := json.Unmarshal([]byte(checksRaw), &c.Checks); err != nil {
			return protocol.PurpleCampaign{}, fmt.Errorf("store: unmarshal campaign checks: %w", err)
		}
	}
	c.StartedAt, _ = parseTime(startStr)
	if compStr != "" {
		if t, err := parseTime(compStr); err == nil {
			c.CompletedAt = &t
		}
	}
	return c, nil
}

// --- Enrollment Tokens ---

func isSHA256Hex(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		b := s[i]
		if !((b >= '0' && b <= '9') || (b >= 'a' && b <= 'f')) {
			return false
		}
	}
	return true
}

func marshalStringSliceJSON(v []string) (string, error) {
	if v == nil {
		v = []string{}
	}
	raw, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

func marshalUint16SliceJSON(v []uint16) (string, error) {
	if v == nil {
		v = []uint16{}
	}
	raw, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

// InsertEnrollmentToken persists an EnrollmentToken indexed strictly by its SHA-256 hex digest.
// RawToken is never stored in SQLite.
func (s *Store) InsertEnrollmentToken(ctx context.Context, tok protocol.EnrollmentToken, tokenHash string) error {
	if !protocol.IsValidIdentifier(tok.TokenID) {
		return fmt.Errorf("%w: token_id=%q", protocol.ErrInvalidIdentifier, tok.TokenID)
	}
	cleanHash := strings.ToLower(strings.TrimSpace(tokenHash))
	if !isSHA256Hex(cleanHash) {
		return errors.New("store: token_hash must be a 64-character lowercase SHA-256 hex digest")
	}
	if tok.Role != "role:starfort" && tok.Role != "role:sapper" {
		return fmt.Errorf("store: invalid enrollment role %q", tok.Role)
	}
	if !tok.Platform.IsValid() {
		return fmt.Errorf("store: invalid enrollment platform %q", tok.Platform)
	}
	if tok.MaxUses < 1 {
		return fmt.Errorf("store: enrollment max_uses must be >= 1 (got %d)", tok.MaxUses)
	}
	if tok.Uses < 0 {
		return fmt.Errorf("store: enrollment uses cannot be negative (got %d)", tok.Uses)
	}
	if tok.ExpiresAt.IsZero() || tok.CreatedAt.IsZero() {
		return fmt.Errorf("%w: expires_at and created_at are required", protocol.ErrInvalidTimestamp)
	}

	var exists int
	if err := s.db.QueryRowContext(ctx,
		`SELECT 1 FROM enrollment_tokens WHERE token_id = ? OR token_hash = ?`,
		tok.TokenID, cleanHash,
	).Scan(&exists); err == nil {
		return fmt.Errorf("%w: enrollment token %q", ErrDuplicateID, tok.TokenID)
	}

	svcsJSON, err := marshalStringSliceJSON(tok.AllowedServices)
	if err != nil {
		return fmt.Errorf("store: marshal allowed_services: %w", err)
	}
	pkgsJSON, err := marshalStringSliceJSON(tok.AllowedPackages)
	if err != nil {
		return fmt.Errorf("store: marshal allowed_packages: %w", err)
	}
	fwPortsJSON, err := marshalUint16SliceJSON(tok.AllowedFirewallPorts)
	if err != nil {
		return fmt.Errorf("store: marshal allowed_firewall_ports: %w", err)
	}
	k8sNSJSON, err := marshalStringSliceJSON(tok.AllowedK8sNamespaces)
	if err != nil {
		return fmt.Errorf("store: marshal allowed_k8s_namespaces: %w", err)
	}
	intendedPortsJSON, err := marshalUint16SliceJSON(tok.IntendedPublicPorts)
	if err != nil {
		return fmt.Errorf("store: marshal intended_public_ports: %w", err)
	}

	_, err = s.db.ExecContext(ctx,
		`INSERT INTO enrollment_tokens (
			token_id, token_hash, role, platform, agent_id_prefix, cluster_name,
			read_only, allowed_services_json, allowed_packages_json, allowed_fw_ports_json,
			allowed_k8s_ns_json, external_target, intended_ports_json,
			max_uses, uses, expires_at, revoked, created_at
		 ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		tok.TokenID,
		cleanHash,
		tok.Role,
		string(tok.Platform),
		tok.AgentIDPrefix,
		tok.ClusterName,
		boolToInt(tok.ReadOnly),
		svcsJSON,
		pkgsJSON,
		fwPortsJSON,
		k8sNSJSON,
		tok.ExternalTarget,
		intendedPortsJSON,
		tok.MaxUses,
		tok.Uses,
		formatTime(tok.ExpiresAt),
		boolToInt(tok.Revoked),
		formatTime(tok.CreatedAt),
	)
	if err != nil {
		return fmt.Errorf("store: insert enrollment token %q: %w", tok.TokenID, err)
	}
	return nil
}

const enrollmentTokenSelectCols = `
	token_id, role, platform, agent_id_prefix, cluster_name,
	read_only, allowed_services_json, allowed_packages_json, allowed_fw_ports_json,
	allowed_k8s_ns_json, external_target, intended_ports_json,
	max_uses, uses, expires_at, revoked, created_at`

func scanEnrollmentToken(sc rowScanner) (protocol.EnrollmentToken, error) {
	var tok protocol.EnrollmentToken
	var platformStr, svcsRaw, pkgsRaw, fwRaw, k8sRaw, intendedRaw, expStr, createdStr string
	var readOnly, revoked int
	if err := sc.Scan(
		&tok.TokenID,
		&tok.Role,
		&platformStr,
		&tok.AgentIDPrefix,
		&tok.ClusterName,
		&readOnly,
		&svcsRaw,
		&pkgsRaw,
		&fwRaw,
		&k8sRaw,
		&tok.ExternalTarget,
		&intendedRaw,
		&tok.MaxUses,
		&tok.Uses,
		&expStr,
		&revoked,
		&createdStr,
	); err != nil {
		return protocol.EnrollmentToken{}, err
	}
	tok.Platform = protocol.EnrollmentPlatform(platformStr)
	tok.ReadOnly = readOnly != 0
	tok.Revoked = revoked != 0
	tok.RawToken = "" // Never populated from SQLite

	if svcsRaw != "" {
		if err := json.Unmarshal([]byte(svcsRaw), &tok.AllowedServices); err != nil {
			return protocol.EnrollmentToken{}, fmt.Errorf("store: unmarshal allowed_services: %w", err)
		}
		if len(tok.AllowedServices) == 0 {
			tok.AllowedServices = nil
		}
	}
	if pkgsRaw != "" {
		if err := json.Unmarshal([]byte(pkgsRaw), &tok.AllowedPackages); err != nil {
			return protocol.EnrollmentToken{}, fmt.Errorf("store: unmarshal allowed_packages: %w", err)
		}
		if len(tok.AllowedPackages) == 0 {
			tok.AllowedPackages = nil
		}
	}
	if fwRaw != "" {
		if err := json.Unmarshal([]byte(fwRaw), &tok.AllowedFirewallPorts); err != nil {
			return protocol.EnrollmentToken{}, fmt.Errorf("store: unmarshal allowed_firewall_ports: %w", err)
		}
		if len(tok.AllowedFirewallPorts) == 0 {
			tok.AllowedFirewallPorts = nil
		}
	}
	if k8sRaw != "" {
		if err := json.Unmarshal([]byte(k8sRaw), &tok.AllowedK8sNamespaces); err != nil {
			return protocol.EnrollmentToken{}, fmt.Errorf("store: unmarshal allowed_k8s_namespaces: %w", err)
		}
		if len(tok.AllowedK8sNamespaces) == 0 {
			tok.AllowedK8sNamespaces = nil
		}
	}
	if intendedRaw != "" {
		if err := json.Unmarshal([]byte(intendedRaw), &tok.IntendedPublicPorts); err != nil {
			return protocol.EnrollmentToken{}, fmt.Errorf("store: unmarshal intended_public_ports: %w", err)
		}
		if len(tok.IntendedPublicPorts) == 0 {
			tok.IntendedPublicPorts = nil
		}
	}
	tok.ExpiresAt, _ = parseTime(expStr)
	tok.CreatedAt, _ = parseTime(createdStr)
	return tok, nil
}

// ListEnrollmentTokens returns all stored EnrollmentTokens ordered newest first without RawToken.
func (s *Store) ListEnrollmentTokens(ctx context.Context) ([]protocol.EnrollmentToken, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+enrollmentTokenSelectCols+`
		 FROM enrollment_tokens
		 ORDER BY created_at DESC, token_id DESC`,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []protocol.EnrollmentToken{}
	for rows.Next() {
		tok, err := scanEnrollmentToken(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, tok)
	}
	return out, rows.Err()
}

// GetEnrollmentToken retrieves an EnrollmentToken by tokenID (never populating RawToken).
func (s *Store) GetEnrollmentToken(ctx context.Context, tokenID string) (*protocol.EnrollmentToken, error) {
	row := s.db.QueryRowContext(ctx,
		`SELECT `+enrollmentTokenSelectCols+`
		 FROM enrollment_tokens WHERE token_id = ?`,
		tokenID,
	)
	tok, err := scanEnrollmentToken(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &tok, nil
}

// GetEnrollmentTokenByHash retrieves an EnrollmentToken by its SHA-256 hex digest (never populating RawToken).
func (s *Store) GetEnrollmentTokenByHash(ctx context.Context, tokenHash string) (*protocol.EnrollmentToken, error) {
	cleanHash := strings.ToLower(strings.TrimSpace(tokenHash))
	if !isSHA256Hex(cleanHash) {
		return nil, ErrNotFound
	}
	row := s.db.QueryRowContext(ctx,
		`SELECT `+enrollmentTokenSelectCols+`
		 FROM enrollment_tokens WHERE token_hash = ?`,
		cleanHash,
	)
	tok, err := scanEnrollmentToken(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &tok, nil
}

// ConsumeEnrollmentToken atomically validates and increments uses by 1 for the token matching tokenHash.
// Returns sentinel errors ErrEnrollmentTokenInvalid, ErrEnrollmentTokenRevoked, ErrEnrollmentTokenExpired,
// or ErrEnrollmentTokenExhausted on failure without incrementing uses.
func (s *Store) ConsumeEnrollmentToken(ctx context.Context, tokenHash string, now time.Time) (*protocol.EnrollmentToken, error) {
	cleanHash := strings.ToLower(strings.TrimSpace(tokenHash))
	if !isSHA256Hex(cleanHash) {
		return nil, ErrEnrollmentTokenInvalid
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	row := tx.QueryRowContext(ctx,
		`SELECT `+enrollmentTokenSelectCols+`
		 FROM enrollment_tokens WHERE token_hash = ?`,
		cleanHash,
	)
	tok, err := scanEnrollmentToken(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrEnrollmentTokenInvalid
	}
	if err != nil {
		return nil, err
	}

	if tok.Revoked {
		return nil, ErrEnrollmentTokenRevoked
	}
	if !now.UTC().Before(tok.ExpiresAt.UTC()) {
		return nil, ErrEnrollmentTokenExpired
	}
	if tok.Uses >= tok.MaxUses {
		return nil, ErrEnrollmentTokenExhausted
	}

	res, err := tx.ExecContext(ctx,
		`UPDATE enrollment_tokens
		 SET uses = uses + 1
		 WHERE token_id = ? AND revoked = 0 AND uses < max_uses`,
		tok.TokenID,
	)
	if err != nil {
		return nil, fmt.Errorf("store: increment enrollment token uses: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return nil, err
	}
	if affected == 0 {
		return nil, ErrEnrollmentTokenExhausted
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}

	tok.Uses++
	tok.RawToken = ""
	return &tok, nil
}

// RevokeEnrollmentToken marks tokenID as revoked in SQLite or returns ErrNotFound if absent.
func (s *Store) RevokeEnrollmentToken(ctx context.Context, tokenID string) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE enrollment_tokens SET revoked = 1 WHERE token_id = ?`,
		tokenID,
	)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}
