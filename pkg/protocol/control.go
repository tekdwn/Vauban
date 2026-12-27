package protocol

import (
	"fmt"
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
