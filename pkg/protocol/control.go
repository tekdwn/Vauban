package protocol

import (
	"fmt"
	"net/url"
	"strings"
	"time"
)

// HeartbeatRequest is sent by a starfort (or sapper) agent to register presence
// and report basic runtime metadata over mTLS.
type HeartbeatRequest struct {
	Hostname string    `json:"hostname,omitempty"`
	Version  string    `json:"version,omitempty"`
	SentAt   time.Time `json:"sent_at"`
}

// Validate checks optional hostname formatting on a HeartbeatRequest.
func (h *HeartbeatRequest) Validate() error {
	if h == nil {
		return fmt.Errorf("%w: nil HeartbeatRequest", ErrInvalidIdentifier)
	}
	if h.Hostname != "" {
		if err := validateHostname(h.Hostname); err != nil {
			return err
		}
	}
	if ContainsShellMetacharacters(h.Version) {
		return fmt.Errorf("%w in version", ErrShellMetacharDetected)
	}
	return nil
}

// HeartbeatResponse is returned by vauban-server acknowledging an agent heartbeat.
type HeartbeatResponse struct {
	AgentID      string    `json:"agent_id"`
	Role         string    `json:"role"`
	ServerTime   time.Time `json:"server_time"`
	PendingTasks int       `json:"pending_tasks"`
}

// CertRenewalRequest carries a PEM-encoded PKCS#10 CSR submitted over mTLS by an
// already-authenticated, unrevoked agent to renew its short-lived leaf certificate.
type CertRenewalRequest struct {
	CSRPEM string `json:"csr_pem"`
}

// CertRenewalResponse returns the renewed short-lived leaf certificate chain PEM.
type CertRenewalResponse struct {
	CertificatePEM string    `json:"certificate_pem"`
	SerialHex      string    `json:"serial_hex"`
	ExpiresAt      time.Time `json:"expires_at"`
}

// TaskExecutionStatus enumerates terminal outcomes reported by starfort for a SignedRemediationTask.
type TaskExecutionStatus string

const (
	TaskStatusSucceeded TaskExecutionStatus = "succeeded"
	TaskStatusFailed    TaskExecutionStatus = "failed"
)

// IsValid reports whether s is a valid terminal TaskExecutionStatus.
func (s TaskExecutionStatus) IsValid() bool {
	return s == TaskStatusSucceeded || s == TaskStatusFailed
}

// RemediationTaskResult is posted by starfort after verifying and executing (or rejecting)
// a SignedRemediationTask.
type RemediationTaskResult struct {
	TaskID      string              `json:"task_id"`
	AgentID     string              `json:"agent_id"`
	Status      TaskExecutionStatus `json:"status"`
	Detail      string              `json:"detail,omitempty"`
	CompletedAt time.Time           `json:"completed_at"`
}

// Validate checks structural fields of a RemediationTaskResult.
func (r *RemediationTaskResult) Validate() error {
	if r == nil {
		return fmt.Errorf("%w: nil RemediationTaskResult", ErrInvalidIdentifier)
	}
	if err := validateIdentifier("task_id", r.TaskID); err != nil {
		return err
	}
	if err := validateIdentifier("agent_id", r.AgentID); err != nil {
		return err
	}
	if !r.Status.IsValid() {
		return fmt.Errorf("protocol: invalid task execution status %q", r.Status)
	}
	if len(r.Detail) > 2048 {
		return fmt.Errorf("protocol: detail exceeds 2048 bytes")
	}
	if r.CompletedAt.IsZero() {
		return fmt.Errorf("%w: completed_at is required", ErrInvalidTimestamp)
	}
	return nil
}

// PollRemediationTasksResponse wraps tasks returned by GET /api/v1/starfort/tasks.
type PollRemediationTasksResponse struct {
	Tasks []SignedRemediationTask `json:"tasks"`
}

// PollPerimeterJobsResponse wraps jobs returned by GET /api/v1/sapper/jobs.
type PollPerimeterJobsResponse struct {
	Jobs []PerimeterAuditJob `json:"jobs"`
}

// HostExposurePolicy defines administrative intent for a monitored internal host,
// mapping it to external target names/IPs and listing ports intended to be publicly reachable.
type HostExposurePolicy struct {
	AgentID             string    `json:"agent_id"`
	ExternalTargets     []string  `json:"external_targets,omitempty"`
	IntendedPublicPorts []uint16  `json:"intended_public_ports,omitempty"`
	UpdatedAt           time.Time `json:"updated_at,omitempty"`
}

// Validate checks that a HostExposurePolicy contains valid identifiers, targets, and port numbers.
func (p *HostExposurePolicy) Validate() error {
	if p == nil {
		return fmt.Errorf("%w: nil HostExposurePolicy", ErrInvalidIdentifier)
	}
	if err := validateIdentifier("agent_id", p.AgentID); err != nil {
		return err
	}
	for i, target := range p.ExternalTargets {
		if err := validateTargetHost(target); err != nil {
			return fmt.Errorf("external_targets[%d]: %w", i, err)
		}
	}
	for i, port := range p.IntendedPublicPorts {
		if port == 0 {
			return fmt.Errorf("%w: intended_public_ports[%d]=0", ErrInvalidPort, i)
		}
	}
	return nil
}

// FindingCategory classifies correlated inside-out security findings.
type FindingCategory string

const (
	FindingUnexpectedExposure FindingCategory = "UNEXPECTED_EXPOSURE"
	FindingPostureDrift       FindingCategory = "POSTURE_DRIFT"
)

// FindingSeverity indicates urgency of a security finding.
type FindingSeverity string

const (
	SeverityCritical FindingSeverity = "CRITICAL"
	SeverityHigh     FindingSeverity = "HIGH"
	SeverityMedium   FindingSeverity = "MEDIUM"
	SeverityLow      FindingSeverity = "LOW"
)

// FindingStatus tracks whether a correlated finding is currently active or verified resolved.
type FindingStatus string

const (
	FindingStatusOpen     FindingStatus = "open"
	FindingStatusResolved FindingStatus = "resolved"
)

// SecurityFinding represents a correlated security issue produced by cross-referencing
// internal starfort HostInventory / policy with external sapper PerimeterAuditReport data.
type SecurityFinding struct {
	FindingID    string          `json:"finding_id"`
	Category     FindingCategory `json:"category"`
	Rule         string          `json:"rule"`
	Severity     FindingSeverity `json:"severity"`
	Status       FindingStatus   `json:"status"`
	AgentID      string          `json:"agent_id,omitempty"`
	Hostname     string          `json:"hostname,omitempty"`
	TargetHost   string          `json:"target_host"`
	Port         uint16          `json:"port"`
	Title        string          `json:"title"`
	Description  string          `json:"description"`
	FirstSeenAt  time.Time       `json:"first_seen_at"`
	LastSeenAt   time.Time       `json:"last_seen_at"`
	ResolvedAt   *time.Time      `json:"resolved_at,omitempty"`
	LastReportID string          `json:"last_report_job_id,omitempty"`
}

// ControlMode enumerates vauban-server remediation signing modes.
type ControlMode string

const (
	ControlModeOffline ControlMode = "offline"
	ControlModeActive  ControlMode = "active"
)

// IsValid reports whether m is a supported ControlMode.
func (m ControlMode) IsValid() bool {
	return m == ControlModeOffline || m == ControlModeActive
}

// ServerStatusResponse reports control-plane operating mode on GET /api/v1/admin/status.
type ServerStatusResponse struct {
	ControlMode             ControlMode `json:"control_mode"`
	CanDispatchRemediations bool        `json:"can_dispatch_remediations"`
}

// DispatchRemediationRequest accepts an unsigned typed remediation action in active mode
// (POST /api/v1/admin/remediations/dispatch).
type DispatchRemediationRequest struct {
	TargetAgentID string           `json:"target_agent_id"`
	Action        ActionType       `json:"action"`
	Parameters    ActionParameters `json:"parameters"`
	TTLSeconds    int              `json:"ttl_seconds,omitempty"`
}

// Validate checks target_agent_id, compiled action type, typed parameters, and optional TTL bounds (60..900s).
func (r *DispatchRemediationRequest) Validate() error {
	if r == nil {
		return fmt.Errorf("%w: nil DispatchRemediationRequest", ErrInvalidIdentifier)
	}
	if err := validateIdentifier("target_agent_id", r.TargetAgentID); err != nil {
		return err
	}
	if !r.Action.IsValid() {
		return fmt.Errorf("%w: %q", ErrInvalidActionType, r.Action)
	}
	if err := r.Parameters.ValidateFor(r.Action); err != nil {
		return err
	}
	if r.TTLSeconds != 0 && (r.TTLSeconds < 60 || r.TTLSeconds > 900) {
		return fmt.Errorf("%w: ttl_seconds must be between 60 and 900 (got %d)", ErrInvalidTimestamp, r.TTLSeconds)
	}
	return nil
}

// AuditSchedule defines a recurring sapper perimeter audit executed by vauban-server.
// When SyncFromInventory is true, AgentID must be set and the scheduler dynamically merges
// all non-loopback listening TCP ports reported by that starfort agent (plus policy and any
// extra pinned Ports) every time the schedule fires.
type AuditSchedule struct {
	ScheduleID        string     `json:"schedule_id"`
	AgentID           string     `json:"agent_id,omitempty"`
	SyncFromInventory bool       `json:"sync_from_inventory,omitempty"`
	TargetHost        string     `json:"target_host"`
	Ports             []uint16   `json:"ports"`
	IntervalSeconds   int        `json:"interval_seconds"`
	CheckTLS          bool       `json:"check_tls"`
	CheckHTTPHeaders  bool       `json:"check_http_headers"`
	CheckHTTPPaths    bool       `json:"check_http_paths,omitempty"`
	CheckSSH          bool       `json:"check_ssh,omitempty"`
	Enabled           bool       `json:"enabled"`
	LastRunAt         *time.Time `json:"last_run_at,omitempty"`
	NextRunAt         *time.Time `json:"next_run_at,omitempty"`
	CreatedAt         time.Time  `json:"created_at"`
}

// Validate checks identifiers, target host, port list, interval bounds (60..86400s), and timestamps.
func (s *AuditSchedule) Validate() error {
	if s == nil {
		return fmt.Errorf("%w: nil AuditSchedule", ErrInvalidIdentifier)
	}
	if err := validateIdentifier("schedule_id", s.ScheduleID); err != nil {
		return err
	}
	if s.AgentID != "" {
		if err := validateIdentifier("agent_id", s.AgentID); err != nil {
			return err
		}
	}
	if s.SyncFromInventory && s.AgentID == "" {
		return fmt.Errorf("%w: agent_id is required when sync_from_inventory is true", ErrInvalidIdentifier)
	}
	if err := validateTargetHost(s.TargetHost); err != nil {
		return err
	}
	if !s.SyncFromInventory && len(s.Ports) == 0 {
		return fmt.Errorf("%w: at least one port is required", ErrInvalidPort)
	}
	if len(s.Ports) > MaxPortsPerAuditJob {
		return fmt.Errorf("%w: ports count %d exceeds maximum %d", ErrInvalidPort, len(s.Ports), MaxPortsPerAuditJob)
	}
	seen := make(map[uint16]struct{}, len(s.Ports))
	for i, port := range s.Ports {
		if port == 0 {
			return fmt.Errorf("%w: ports[%d]=0", ErrInvalidPort, i)
		}
		if _, dup := seen[port]; dup {
			return fmt.Errorf("%w: duplicate port %d", ErrInvalidPort, port)
		}
		seen[port] = struct{}{}
	}
	if s.IntervalSeconds < 60 || s.IntervalSeconds > 86400 {
		return fmt.Errorf("%w: interval_seconds must be between 60 and 86400 (got %d)", ErrInvalidTimestamp, s.IntervalSeconds)
	}
	if s.CreatedAt.IsZero() {
		return fmt.Errorf("%w: created_at is required", ErrInvalidTimestamp)
	}
	return nil
}

// Supported AlertWebhook event names.
const (
	WebhookEventFindingOpened        = "finding_opened"
	WebhookEventFindingResolved      = "finding_resolved"
	WebhookEventRemediationCompleted = "remediation_completed"
	WebhookEventCampaignCompleted    = "campaign_completed"
)

// IsValidWebhookEvent reports whether event belongs to the supported alert webhook event set.
func IsValidWebhookEvent(event string) bool {
	switch event {
	case WebhookEventFindingOpened, WebhookEventFindingResolved, WebhookEventRemediationCompleted, WebhookEventCampaignCompleted:
		return true
	default:
		return false
	}
}

// AlertWebhook configures an outbound webhook endpoint for security lifecycle events.
// Secret is accepted on write and never serialized back on read; HasSecret indicates configuration.
type AlertWebhook struct {
	WebhookID  string     `json:"webhook_id"`
	Name       string     `json:"name"`
	URL        string     `json:"url"`
	Secret     string     `json:"secret,omitempty"`
	HasSecret  bool       `json:"has_secret"`
	Events     []string   `json:"events"`
	Enabled    bool       `json:"enabled"`
	LastStatus string     `json:"last_status,omitempty"`
	LastSentAt *time.Time `json:"last_sent_at,omitempty"`
	CreatedAt  time.Time  `json:"created_at"`
}

// Validate checks webhook identifier, name, HTTP/HTTPS URL, subscribed events, and timestamp.
func (w *AlertWebhook) Validate() error {
	if w == nil {
		return fmt.Errorf("%w: nil AlertWebhook", ErrInvalidIdentifier)
	}
	if err := validateIdentifier("webhook_id", w.WebhookID); err != nil {
		return err
	}
	if strings.TrimSpace(w.Name) == "" || len(w.Name) > 128 {
		return fmt.Errorf("%w: webhook name must be 1..128 bytes", ErrInvalidIdentifier)
	}
	for i := 0; i < len(w.Name); i++ {
		if w.Name[i] < 0x20 || w.Name[i] == 0x7f {
			return fmt.Errorf("%w in webhook name", ErrShellMetacharDetected)
		}
	}
	if w.URL == "" || strings.ContainsAny(w.URL, " \t\r\n") {
		return fmt.Errorf("protocol: invalid webhook url")
	}
	u, err := url.Parse(w.URL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("protocol: webhook url must be a valid http or https URL")
	}
	if len(w.Events) == 0 {
		return fmt.Errorf("protocol: at least one webhook event is required")
	}
	seen := make(map[string]struct{}, len(w.Events))
	for i, ev := range w.Events {
		if !IsValidWebhookEvent(ev) {
			return fmt.Errorf("protocol: events[%d]=%q is not a valid webhook event", i, ev)
		}
		if _, dup := seen[ev]; dup {
			return fmt.Errorf("protocol: duplicate webhook event %q", ev)
		}
		seen[ev] = struct{}{}
	}
	if w.CreatedAt.IsZero() {
		return fmt.Errorf("%w: created_at is required", ErrInvalidTimestamp)
	}
	return nil
}

// CampaignTemplate enumerates repeatable Purple Team exercise playbooks.
type CampaignTemplate string

const (
	CampaignPerimeterExposureDrill CampaignTemplate = "perimeter_exposure_drill"
	CampaignTLSHardening           CampaignTemplate = "tls_http_hardening"
	CampaignSSHBastionAudit        CampaignTemplate = "ssh_bastion_audit"
	CampaignFullPurpleBaseline     CampaignTemplate = "full_purple_baseline"
)

// IsValid reports whether t is a supported CampaignTemplate.
func (t CampaignTemplate) IsValid() bool {
	switch t {
	case CampaignPerimeterExposureDrill, CampaignTLSHardening, CampaignSSHBastionAudit, CampaignFullPurpleBaseline:
		return true
	default:
		return false
	}
}

// CampaignCheckItem records one Red or Blue evaluation check inside a PurpleCampaign scorecard.
type CampaignCheckItem struct {
	ID       string `json:"id"`
	Team     string `json:"team"` // "red" or "blue"
	Name     string `json:"name"`
	Passed   bool   `json:"passed"`
	Severity string `json:"severity,omitempty"`
	Detail   string `json:"detail,omitempty"`
}

// PurpleCampaign tracks a scoped Red-vs-Blue exercise run and its correlated scorecard.
type PurpleCampaign struct {
	CampaignID  string              `json:"campaign_id"`
	Name        string              `json:"name"`
	Template    CampaignTemplate    `json:"template"`
	TargetHost  string              `json:"target_host"`
	AgentID     string              `json:"agent_id,omitempty"`
	Ports       []uint16            `json:"ports,omitempty"`
	JobID       string              `json:"job_id,omitempty"`
	Status      string              `json:"status"` // "running", "completed", "failed"
	Score       int                 `json:"score"`
	Checks      []CampaignCheckItem `json:"checks,omitempty"`
	StartedAt   time.Time           `json:"started_at"`
	CompletedAt *time.Time          `json:"completed_at,omitempty"`
}

// ControlPlaneEvent is broadcast over the admin SSE stream (GET /api/v1/admin/events)
// to drive real-time UI updates and topology animations.
type ControlPlaneEvent struct {
	Type       string    `json:"type"`
	Timestamp  time.Time `json:"timestamp"`
	AgentID    string    `json:"agent_id,omitempty"`
	TargetHost string    `json:"target_host,omitempty"`
	TaskID     string    `json:"task_id,omitempty"`
	JobID      string    `json:"job_id,omitempty"`
	CampaignID string    `json:"campaign_id,omitempty"`
	Detail     string    `json:"detail,omitempty"`
}
