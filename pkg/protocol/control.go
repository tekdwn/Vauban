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

// EnrollmentPlatform enumerates supported automated onboarding targets.
type EnrollmentPlatform string

const (
	EnrollPlatformLinux      EnrollmentPlatform = "linux"
	EnrollPlatformKubernetes EnrollmentPlatform = "kubernetes"
	EnrollPlatformDocker     EnrollmentPlatform = "docker"
)

// IsValid reports whether p is a supported EnrollmentPlatform.
func (p EnrollmentPlatform) IsValid() bool {
	switch p {
	case EnrollPlatformLinux, EnrollPlatformKubernetes, EnrollPlatformDocker:
		return true
	default:
		return false
	}
}

// EnrollmentToken represents a short-lived bootstrap token authorizing CSR-based agent onboarding.
// RawToken is populated ONLY in the single creation response and never stored or returned on reads.
type EnrollmentToken struct {
	TokenID              string             `json:"token_id"`
	Role                 string             `json:"role"` // "role:starfort" or "role:sapper"
	Platform             EnrollmentPlatform `json:"platform"`
	AgentIDPrefix        string             `json:"agent_id_prefix,omitempty"`
	ClusterName          string             `json:"cluster_name,omitempty"`
	ReadOnly             bool               `json:"read_only"`
	AllowedServices      []string           `json:"allowed_services,omitempty"`
	AllowedPackages      []string           `json:"allowed_packages,omitempty"`
	AllowedFirewallPorts []uint16           `json:"allowed_firewall_ports,omitempty"`
	AllowedK8sNamespaces []string           `json:"allowed_k8s_namespaces,omitempty"`
	ExternalTarget       string             `json:"external_target,omitempty"`
	IntendedPublicPorts  []uint16           `json:"intended_public_ports,omitempty"`
	MaxUses              int                `json:"max_uses"`
	Uses                 int                `json:"uses"`
	ExpiresAt            time.Time          `json:"expires_at"`
	Revoked              bool               `json:"revoked"`
	CreatedAt            time.Time          `json:"created_at"`
	RawToken             string             `json:"token,omitempty"`
}

// CreateEnrollmentTokenRequest creates a scoped enrollment token via POST /api/v1/admin/enroll/tokens.
type CreateEnrollmentTokenRequest struct {
	Role                 string             `json:"role"`
	Platform             EnrollmentPlatform `json:"platform"`
	AgentIDPrefix        string             `json:"agent_id_prefix,omitempty"`
	ClusterName          string             `json:"cluster_name,omitempty"`
	ReadOnly             *bool              `json:"read_only,omitempty"`
	AllowedServices      []string           `json:"allowed_services,omitempty"`
	AllowedPackages      []string           `json:"allowed_packages,omitempty"`
	AllowedFirewallPorts []uint16           `json:"allowed_firewall_ports,omitempty"`
	AllowedK8sNamespaces []string           `json:"allowed_k8s_namespaces,omitempty"`
	ExternalTarget       string             `json:"external_target,omitempty"`
	IntendedPublicPorts  []uint16           `json:"intended_public_ports,omitempty"`
	TTLSeconds           int                `json:"ttl_seconds,omitempty"`
	MaxUses              int                `json:"max_uses,omitempty"`
}

// Validate checks role, platform, optional identifiers/allowlists, TTL (300..86400s), and MaxUses (1..1000).
func (r *CreateEnrollmentTokenRequest) Validate() error {
	if r == nil {
		return fmt.Errorf("%w: nil CreateEnrollmentTokenRequest", ErrInvalidIdentifier)
	}
	if r.Role != "role:starfort" && r.Role != "role:sapper" {
		return fmt.Errorf("protocol: role must be 'role:starfort' or 'role:sapper' (got %q)", r.Role)
	}
	if !r.Platform.IsValid() {
		return fmt.Errorf("protocol: invalid enrollment platform %q", r.Platform)
	}
	if r.AgentIDPrefix != "" {
		if err := validateIdentifier("agent_id_prefix", r.AgentIDPrefix); err != nil {
			return err
		}
	}
	if r.ClusterName != "" {
		if ContainsShellMetacharacters(r.ClusterName) {
			return fmt.Errorf("%w in cluster_name", ErrShellMetacharDetected)
		}
		if !reK8sName.MatchString(r.ClusterName) {
			return fmt.Errorf("%w: invalid cluster_name %q (RFC 1123 label required)", ErrInvalidIdentifier, r.ClusterName)
		}
	}
	if r.ExternalTarget != "" {
		if err := validateTargetHost(r.ExternalTarget); err != nil {
			return err
		}
	}
	for i, svc := range r.AllowedServices {
		if ContainsShellMetacharacters(svc) || svc == "" {
			return fmt.Errorf("protocol: invalid allowed_services[%d]", i)
		}
	}
	for i, pkg := range r.AllowedPackages {
		if ContainsShellMetacharacters(pkg) || pkg == "" {
			return fmt.Errorf("protocol: invalid allowed_packages[%d]", i)
		}
	}
	for i, port := range r.AllowedFirewallPorts {
		if port == 0 {
			return fmt.Errorf("%w: allowed_firewall_ports[%d]=0", ErrInvalidPort, i)
		}
	}
	for i, port := range r.IntendedPublicPorts {
		if port == 0 {
			return fmt.Errorf("%w: intended_public_ports[%d]=0", ErrInvalidPort, i)
		}
	}
	for i, ns := range r.AllowedK8sNamespaces {
		if ContainsShellMetacharacters(ns) || !reK8sName.MatchString(ns) {
			return fmt.Errorf("protocol: invalid allowed_k8s_namespaces[%d]=%q", i, ns)
		}
	}
	if r.TTLSeconds != 0 && (r.TTLSeconds < 300 || r.TTLSeconds > 86400) {
		return fmt.Errorf("%w: ttl_seconds must be between 300 and 86400 (got %d)", ErrInvalidTimestamp, r.TTLSeconds)
	}
	if r.MaxUses != 0 && (r.MaxUses < 1 || r.MaxUses > 1000) {
		return fmt.Errorf("protocol: max_uses must be between 1 and 1000 (got %d)", r.MaxUses)
	}
	return nil
}

// EnrollCSRRequest is posted by `starfort enroll` or `sapper enroll` to exchange a bootstrap token
// and a locally generated PKCS#10 CSR for a short-lived mTLS client certificate.
type EnrollCSRRequest struct {
	Token    string             `json:"token"`
	AgentID  string             `json:"agent_id"`
	CSRPEM   string             `json:"csr_pem"`
	Hostname string             `json:"hostname,omitempty"`
	Platform EnrollmentPlatform `json:"platform,omitempty"`
}

// Validate checks token presence, agent_id format, CSR PEM presence, and optional hostname/platform.
func (r *EnrollCSRRequest) Validate() error {
	if r == nil {
		return fmt.Errorf("%w: nil EnrollCSRRequest", ErrInvalidIdentifier)
	}
	if len(r.Token) < 16 || ContainsShellMetacharacters(r.Token) {
		return fmt.Errorf("protocol: invalid enrollment token")
	}
	if err := validateIdentifier("agent_id", r.AgentID); err != nil {
		return err
	}
	if !strings.Contains(r.CSRPEM, "BEGIN CERTIFICATE REQUEST") {
		return fmt.Errorf("protocol: csr_pem must contain a PEM-encoded PKCS#10 CSR")
	}
	if r.Hostname != "" {
		if err := validateHostname(r.Hostname); err != nil {
			return err
		}
	}
	if r.Platform != "" && !r.Platform.IsValid() {
		return fmt.Errorf("protocol: invalid enrollment platform %q", r.Platform)
	}
	return nil
}

// EnrollCSRResponse returns the issued leaf certificate chain and trust material to the enrolling agent.
type EnrollCSRResponse struct {
	AgentID             string    `json:"agent_id"`
	Role                string    `json:"role"`
	CertificatePEM      string    `json:"certificate_pem"`
	CACertPEM           string    `json:"ca_cert_pem"`
	CAFingerprintSHA256 string    `json:"ca_fingerprint_sha256"`
	AdminEd25519PubPEM  string    `json:"admin_ed25519_pub_pem,omitempty"`
	ServerURL           string    `json:"server_url"`
	ExpiresAt           time.Time `json:"expires_at"`
}
