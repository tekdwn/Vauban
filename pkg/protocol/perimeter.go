package protocol

import (
	"fmt"
	"time"
)

// MaxPortsPerAuditJob bounds the number of ports a single PerimeterAuditJob can probe.
const MaxPortsPerAuditJob = 64

// PerimeterAuditJob defines a scoped, non-destructive external exposure check
// polled and executed by a sapper perimeter auditing agent.
type PerimeterAuditJob struct {
	JobID            string    `json:"job_id"`
	TargetHost       string    `json:"target_host"`
	Ports            []uint16  `json:"ports"`
	CheckTLS         bool      `json:"check_tls"`
	CheckHTTPHeaders bool      `json:"check_http_headers"`
	CheckHTTPPaths   bool      `json:"check_http_paths,omitempty"`
	CheckSSH         bool      `json:"check_ssh,omitempty"`
	CreatedAt        time.Time `json:"created_at"`
}

// Validate checks that a PerimeterAuditJob specifies a valid job ID, safe target host,
// at least one non-zero TCP port, and a non-zero creation timestamp.
func (j *PerimeterAuditJob) Validate() error {
	if j == nil {
		return fmt.Errorf("%w: nil PerimeterAuditJob", ErrInvalidIdentifier)
	}
	if err := validateIdentifier("job_id", j.JobID); err != nil {
		return err
	}
	if err := validateTargetHost(j.TargetHost); err != nil {
		return err
	}
	if len(j.Ports) == 0 {
		return fmt.Errorf("%w: at least one port is required", ErrInvalidPort)
	}
	if len(j.Ports) > MaxPortsPerAuditJob {
		return fmt.Errorf("%w: ports count %d exceeds maximum %d", ErrInvalidPort, len(j.Ports), MaxPortsPerAuditJob)
	}
	seen := make(map[uint16]struct{}, len(j.Ports))
	for i, port := range j.Ports {
		if port == 0 {
			return fmt.Errorf("%w: ports[%d]=0", ErrInvalidPort, i)
		}
		if _, dup := seen[port]; dup {
			return fmt.Errorf("%w: duplicate port %d", ErrInvalidPort, port)
		}
		seen[port] = struct{}{}
	}
	if j.CreatedAt.IsZero() {
		return fmt.Errorf("%w: created_at is required", ErrInvalidTimestamp)
	}
	return nil
}

// PerimeterAuditReport captures the external observations produced by sapper
// for a given PerimeterAuditJob.
type PerimeterAuditReport struct {
	JobID             string                       `json:"job_id"`
	AgentID           string                       `json:"agent_id"`
	TargetHost        string                       `json:"target_host"`
	OwnershipVerified bool                         `json:"ownership_verified"`
	AuditedAt         time.Time                    `json:"audited_at"`
	PortResults       []PortReachability           `json:"port_results"`
	TLSFindings       []TLSCertificateMetadata     `json:"tls_findings,omitempty"`
	HTTPFindings      []HTTPSecurityHeaderFindings `json:"http_findings,omitempty"`
	SSHFindings       []SSHBannerMetadata          `json:"ssh_findings,omitempty"`
}

// ExposedPathFinding records a passively discovered sensitive HTTP path on a reachable service.
type ExposedPathFinding struct {
	Path       string `json:"path"`
	StatusCode int    `json:"status_code"`
	Evidence   string `json:"evidence,omitempty"`
}

// SSHBannerMetadata records the server identification banner read during a passive SSH probe.
type SSHBannerMetadata struct {
	Port            uint16 `json:"port"`
	Banner          string `json:"banner"`
	ProtocolVersion string `json:"protocol_version,omitempty"`
}

// PortReachability records whether a TCP port on TargetHost accepted an external connection.
type PortReachability struct {
	Port      uint16 `json:"port"`
	Reachable bool   `json:"reachable"`
	LatencyMs int64  `json:"latency_ms,omitempty"`
	Error     string `json:"error,omitempty"`
}

// TLSCertificateMetadata records TLS handshake negotiation and leaf X.509 certificate metadata.
type TLSCertificateMetadata struct {
	Port            uint16    `json:"port"`
	ProtocolVersion string    `json:"protocol_version"` // e.g., "TLS 1.3", "TLS 1.2"
	CipherSuite     string    `json:"cipher_suite,omitempty"`
	Subject         string    `json:"subject"`
	Issuer          string    `json:"issuer"`
	SANs            []string  `json:"sans,omitempty"`
	NotBefore       time.Time `json:"not_before"`
	ExpiresAt       time.Time `json:"expires_at"`
	DaysUntilExpiry int       `json:"days_until_expiry"`
	Expired         bool      `json:"expired"`
	VerifiedChain   bool      `json:"verified_chain"`
}

// HeaderCheck captures presence and observed value for a single HTTP security response header.
type HeaderCheck struct {
	Present bool   `json:"present"`
	Value   string `json:"value,omitempty"`
}

// HTTPSecurityHeaderFindings captures passive HTTP response security header observations
// and Server banner exposure for a reachable HTTP/HTTPS service.
type HTTPSecurityHeaderFindings struct {
	Port                    uint16               `json:"port"`
	StatusCode              int                  `json:"status_code"`
	HSTS                    HeaderCheck          `json:"hsts"`
	CSP                     HeaderCheck          `json:"csp"`
	XFrameOptions           HeaderCheck          `json:"x_frame_options"`
	XContentTypeOptions     HeaderCheck          `json:"x_content_type_options"`
	ReferrerPolicy          HeaderCheck          `json:"referrer_policy"`
	ServerBannerExposed     bool                 `json:"server_banner_exposed"`
	ServerBanner            string               `json:"server_banner,omitempty"`
	CORSWildcardCredentials bool                 `json:"cors_wildcard_credentials,omitempty"`
	InsecureCookies         []string             `json:"insecure_cookies,omitempty"`
	ExposedPaths            []ExposedPathFinding `json:"exposed_paths,omitempty"`
}

// Validate verifies structural integrity of a PerimeterAuditReport.
func (r *PerimeterAuditReport) Validate() error {
	if r == nil {
		return fmt.Errorf("%w: nil PerimeterAuditReport", ErrInvalidIdentifier)
	}
	if err := validateIdentifier("job_id", r.JobID); err != nil {
		return err
	}
	if err := validateIdentifier("agent_id", r.AgentID); err != nil {
		return err
	}
	if err := validateTargetHost(r.TargetHost); err != nil {
		return err
	}
	if r.AuditedAt.IsZero() {
		return fmt.Errorf("%w: audited_at is required", ErrInvalidTimestamp)
	}
	if len(r.PortResults) > MaxPortsPerAuditJob {
		return fmt.Errorf("%w: port_results count %d exceeds maximum %d", ErrInvalidPort, len(r.PortResults), MaxPortsPerAuditJob)
	}
	for i, pr := range r.PortResults {
		if pr.Port == 0 {
			return fmt.Errorf("%w: port_results[%d].port=0", ErrInvalidPort, i)
		}
		if pr.LatencyMs < 0 {
			return fmt.Errorf("protocol: port_results[%d].latency_ms cannot be negative", i)
		}
	}
	for i, tf := range r.TLSFindings {
		if tf.Port == 0 {
			return fmt.Errorf("%w: tls_findings[%d].port=0", ErrInvalidPort, i)
		}
		if tf.ProtocolVersion == "" || tf.Issuer == "" || tf.ExpiresAt.IsZero() {
			return fmt.Errorf("protocol: tls_findings[%d] requires protocol_version, issuer, and expires_at", i)
		}
	}
	for i, hf := range r.HTTPFindings {
		if hf.Port == 0 {
			return fmt.Errorf("%w: http_findings[%d].port=0", ErrInvalidPort, i)
		}
		if hf.StatusCode < 100 || hf.StatusCode > 599 {
			return fmt.Errorf("protocol: http_findings[%d].status_code=%d out of range", i, hf.StatusCode)
		}
		if hf.ServerBannerExposed && hf.ServerBanner == "" {
			return fmt.Errorf("protocol: http_findings[%d].server_banner required when server_banner_exposed is true", i)
		}
		for j, name := range hf.InsecureCookies {
			if name == "" {
				return fmt.Errorf("protocol: http_findings[%d].insecure_cookies[%d] cannot be empty", i, j)
			}
		}
		for j, ep := range hf.ExposedPaths {
			if ep.Path == "" || ep.Path[0] != '/' {
				return fmt.Errorf("protocol: http_findings[%d].exposed_paths[%d].path=%q must start with '/'", i, j, ep.Path)
			}
			if ep.StatusCode < 100 || ep.StatusCode > 599 {
				return fmt.Errorf("protocol: http_findings[%d].exposed_paths[%d].status_code=%d out of range", i, j, ep.StatusCode)
			}
		}
	}
	for i, sf := range r.SSHFindings {
		if sf.Port == 0 {
			return fmt.Errorf("%w: ssh_findings[%d].port=0", ErrInvalidPort, i)
		}
		if sf.Banner == "" {
			return fmt.Errorf("protocol: ssh_findings[%d].banner is required", i)
		}
	}
	return nil
}
