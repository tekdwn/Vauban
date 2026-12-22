// Package config loads and validates the local read-only sapper perimeter agent
// configuration, including mTLS credentials, local allowed_targets scope lock,
// expected DNS TXT ownership token, and rate-limiting ceilings.
package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/tekdwn/Vauban/pkg/protocol"
)

const (
	DefaultPollInterval       = 30 * time.Second
	DefaultPollJitter         = 0.20
	DefaultMaxConcurrency     = 4
	MaxAllowedConcurrency     = 32
	DefaultRequestsPerSecond  = 5.0
	MaxAllowedRequestsPerSec  = 50.0
	DefaultProbeTimeout       = 5 * time.Second
	DefaultJobTimeout         = 60 * time.Second
	DefaultUserAgent          = "Vauban-Sapper/0.4 (+non-destructive-perimeter-audit)"
	MaxConfigFileBytes        = 1 << 20 // 1 MiB
)

var (
	ErrInsecureConfigPermissions = errors.New("sapper/config: configuration file must not be group- or world-writable")
	ErrInvalidConfig             = errors.New("sapper/config: invalid configuration")
)

// Config represents the local sapper configuration file.
type Config struct {
	ServerURL            string   `json:"server_url"`
	ServerName           string   `json:"server_name,omitempty"`
	CACertPath           string   `json:"ca_cert_path"`
	ClientCertPath       string   `json:"client_cert_path"`
	ClientKeyPath        string   `json:"client_key_path"`
	AllowedTargets       []string `json:"allowed_targets"`
	OwnershipTXTToken    string   `json:"ownership_txt_token"`
	AllowRawIPWithoutTXT bool     `json:"allow_raw_ip_without_txt,omitempty"`
	MaxConcurrency       int      `json:"max_concurrency,omitempty"`
	RequestsPerSecond    float64  `json:"requests_per_second,omitempty"`
	ProbeTimeoutSeconds  int      `json:"probe_timeout_seconds,omitempty"`
	JobTimeoutSeconds    int      `json:"job_timeout_seconds,omitempty"`
	UserAgent            string   `json:"user_agent,omitempty"`
	PollIntervalSeconds  int      `json:"poll_interval_seconds,omitempty"`
	PollJitterFraction   float64  `json:"poll_jitter_fraction,omitempty"`
}

// LoadFile reads, permission-checks, and parses a sapper JSON configuration file.
func LoadFile(path string) (*Config, error) {
	if strings.TrimSpace(path) == "" {
		return nil, fmt.Errorf("%w: empty config path", ErrInvalidConfig)
	}
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("sapper/config: stat %q: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %q is not a regular file", ErrInvalidConfig, path)
	}
	if runtime.GOOS != "windows" && (info.Mode().Perm()&0o022) != 0 {
		return nil, fmt.Errorf("%w: %q has mode %04o", ErrInsecureConfigPermissions, path, info.Mode().Perm())
	}
	if info.Size() > MaxConfigFileBytes {
		return nil, fmt.Errorf("%w: %q exceeds 1 MiB limit", ErrInvalidConfig, path)
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("sapper/config: read %q: %w", path, err)
	}
	return Parse(raw)
}

// Parse decodes and validates a sapper JSON configuration payload.
func Parse(raw []byte) (*Config, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()

	var cfg Config
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidConfig, err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%w: unexpected trailing JSON data", ErrInvalidConfig)
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// Validate checks required mTLS paths, non-empty allowed_targets, ownership token,
// and hard ceilings on concurrency and rate-limiting.
func (c *Config) Validate() error {
	if c == nil {
		return fmt.Errorf("%w: nil Config", ErrInvalidConfig)
	}
	u, err := url.Parse(strings.TrimSpace(c.ServerURL))
	if err != nil || u.Scheme != "https" || u.Hostname() == "" {
		return fmt.Errorf("%w: server_url must be a valid https:// URL", ErrInvalidConfig)
	}
	c.ServerURL = strings.TrimRight(strings.TrimSpace(c.ServerURL), "/")
	if strings.TrimSpace(c.ServerName) == "" {
		c.ServerName = u.Hostname()
	}

	if strings.TrimSpace(c.CACertPath) == "" {
		return fmt.Errorf("%w: ca_cert_path is required", ErrInvalidConfig)
	}
	if strings.TrimSpace(c.ClientCertPath) == "" {
		return fmt.Errorf("%w: client_cert_path is required", ErrInvalidConfig)
	}
	if strings.TrimSpace(c.ClientKeyPath) == "" {
		return fmt.Errorf("%w: client_key_path is required", ErrInvalidConfig)
	}
	if len(c.AllowedTargets) == 0 {
		return fmt.Errorf("%w: allowed_targets must contain at least one domain or CIDR", ErrInvalidConfig)
	}
	c.OwnershipTXTToken = strings.TrimSpace(c.OwnershipTXTToken)
	if c.OwnershipTXTToken == "" {
		return fmt.Errorf("%w: ownership_txt_token is required", ErrInvalidConfig)
	}
	if protocol.ContainsShellMetacharacters(c.OwnershipTXTToken) {
		return fmt.Errorf("%w: ownership_txt_token contains invalid characters", ErrInvalidConfig)
	}

	if c.MaxConcurrency < 0 || c.MaxConcurrency > MaxAllowedConcurrency {
		return fmt.Errorf("%w: max_concurrency must be between 1 and %d", ErrInvalidConfig, MaxAllowedConcurrency)
	}
	if c.RequestsPerSecond < 0 || c.RequestsPerSecond > MaxAllowedRequestsPerSec {
		return fmt.Errorf("%w: requests_per_second must be between 0 and %.1f", ErrInvalidConfig, MaxAllowedRequestsPerSec)
	}
	if c.ProbeTimeoutSeconds < 0 || c.JobTimeoutSeconds < 0 || c.PollIntervalSeconds < 0 {
		return fmt.Errorf("%w: timeouts and intervals cannot be negative", ErrInvalidConfig)
	}
	if c.PollJitterFraction < 0 || c.PollJitterFraction > 0.5 {
		return fmt.Errorf("%w: poll_jitter_fraction must be within [0.0, 0.5]", ErrInvalidConfig)
	}
	if c.UserAgent != "" && strings.ContainsAny(c.UserAgent, "\r\n\x00") {
		return fmt.Errorf("%w: user_agent contains control characters", ErrInvalidConfig)
	}
	return nil
}

// Concurrency returns the effective max concurrency cap.
func (c *Config) Concurrency() int {
	if c == nil || c.MaxConcurrency <= 0 {
		return DefaultMaxConcurrency
	}
	return c.MaxConcurrency
}

// RPS returns the effective requests-per-second rate cap.
func (c *Config) RPS() float64 {
	if c == nil || c.RequestsPerSecond <= 0 {
		return DefaultRequestsPerSecond
	}
	return c.RequestsPerSecond
}

// ProbeTimeout returns the per-probe dial/request timeout.
func (c *Config) ProbeTimeout() time.Duration {
	if c == nil || c.ProbeTimeoutSeconds <= 0 {
		return DefaultProbeTimeout
	}
	return time.Duration(c.ProbeTimeoutSeconds) * time.Second
}

// JobTimeout returns the maximum total execution duration for a single PerimeterAuditJob.
func (c *Config) JobTimeout() time.Duration {
	if c == nil || c.JobTimeoutSeconds <= 0 {
		return DefaultJobTimeout
	}
	return time.Duration(c.JobTimeoutSeconds) * time.Second
}

// EffectiveUserAgent returns the HTTP User-Agent identifying the Vauban sapper auditor.
func (c *Config) EffectiveUserAgent() string {
	if c == nil || strings.TrimSpace(c.UserAgent) == "" {
		return DefaultUserAgent
	}
	return strings.TrimSpace(c.UserAgent)
}

// PollInterval returns the base polling interval.
func (c *Config) PollInterval() time.Duration {
	if c == nil || c.PollIntervalSeconds <= 0 {
		return DefaultPollInterval
	}
	return time.Duration(c.PollIntervalSeconds) * time.Second
}

// PollJitter returns the polling jitter fraction.
func (c *Config) PollJitter() float64 {
	if c == nil || c.PollJitterFraction <= 0 {
		return DefaultPollJitter
	}
	return c.PollJitterFraction
}
