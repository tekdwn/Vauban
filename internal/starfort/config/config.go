// Package config loads and validates the local read-only starfort agent configuration,
// including mTLS credentials, the pinned offline admin Ed25519 public key, polling
// parameters, and the local remediation allowlist.
package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/tekdwn/Vauban/pkg/protocol"
)

const (
	DefaultPollInterval   = 30 * time.Second
	DefaultPollJitter     = 0.20
	DefaultCommandTimeout = 30 * time.Second
	DefaultPackageManager = "apt"
	// DefaultFirewallBackend defaults to "iptables" (direct /usr/sbin/iptables + ip6tables),
	// which works under CAP_NET_ADMIN / systemd sandboxing without ufw's Python wrapper assumptions.
	DefaultFirewallBackend = "iptables"
	MaxConfigFileBytes     = 1 << 20 // 1 MiB
)

var (
	ErrInsecureConfigPermissions = errors.New("starfort/config: configuration file must not be group- or world-writable")
	ErrInvalidConfig             = errors.New("starfort/config: invalid configuration")

	reK8sLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
)

// RemediationAllowlist defines the strict local execution boundaries for privileged
// actions when starfort is explicitly started with --read-only=false.
type RemediationAllowlist struct {
	AllowedServices      []string `json:"allowed_services,omitempty"`
	AllowedPackages      []string `json:"allowed_packages,omitempty"`
	AllowedFirewallPorts []uint16 `json:"allowed_firewall_ports,omitempty"`
	AllowedK8sNamespaces []string `json:"allowed_k8s_namespaces,omitempty"`
	PackageManager       string   `json:"package_manager,omitempty"`  // "apt" or "dnf"
	FirewallBackend      string   `json:"firewall_backend,omitempty"` // "ufw" or "iptables"
}

// Config represents the local starfort daemon configuration file.
type Config struct {
	ServerURL           string               `json:"server_url"`
	ServerName          string               `json:"server_name,omitempty"`
	CACertPath          string               `json:"ca_cert_path"`
	ClientCertPath      string               `json:"client_cert_path"`
	ClientKeyPath       string               `json:"client_key_path"`
	AdminEd25519PubPath string               `json:"admin_ed25519_pub_path"`
	NonceStatePath      string               `json:"nonce_state_path,omitempty"`
	PollIntervalSeconds int                  `json:"poll_interval_seconds,omitempty"`
	PollJitterFraction  float64              `json:"poll_jitter_fraction,omitempty"`
	ClusterName         string               `json:"cluster_name,omitempty"`
	KubeEnabled         bool                 `json:"kube_enabled,omitempty"`
	KubeAPIServer       string               `json:"kube_api_server,omitempty"`
	KubeTokenPath       string               `json:"kube_token_path,omitempty"`
	KubeCAPath          string               `json:"kube_ca_path,omitempty"`
	KubeNodeName        string               `json:"kube_node_name,omitempty"`
	Allowlist           RemediationAllowlist `json:"allowlist,omitempty"`
}

// LoadFile reads, permission-checks, parses, and validates a starfort JSON config file.
// On Unix platforms, files with group-write or world-write permissions (mode & 0022 != 0)
// are rejected to protect the pinned Ed25519 key path and remediation allowlist from tampering.
func LoadFile(path string) (*Config, error) {
	if strings.TrimSpace(path) == "" {
		return nil, fmt.Errorf("%w: empty config path", ErrInvalidConfig)
	}
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("starfort/config: stat %q: %w", path, err)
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
		return nil, fmt.Errorf("starfort/config: read %q: %w", path, err)
	}
	return Parse(raw)
}

// Parse decodes and validates a JSON starfort configuration payload.
func Parse(raw []byte) (*Config, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()

	var cfg Config
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidConfig, err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%w: unexpected trailing data", ErrInvalidConfig)
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// Validate checks required paths, HTTPS server URL, jitter/interval bounds, and allowlist entries.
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
	if strings.TrimSpace(c.AdminEd25519PubPath) == "" {
		return fmt.Errorf("%w: admin_ed25519_pub_path is required", ErrInvalidConfig)
	}

	if c.PollIntervalSeconds < 0 {
		return fmt.Errorf("%w: poll_interval_seconds cannot be negative", ErrInvalidConfig)
	}
	if c.PollJitterFraction < 0 || c.PollJitterFraction > 0.5 {
		return fmt.Errorf("%w: poll_jitter_fraction must be within [0.0, 0.5]", ErrInvalidConfig)
	}

	if c.Allowlist.PackageManager == "" {
		c.Allowlist.PackageManager = DefaultPackageManager
	}
	switch c.Allowlist.PackageManager {
	case "apt", "dnf":
	default:
		return fmt.Errorf("%w: unsupported allowlist.package_manager %q (expected \"apt\" or \"dnf\")", ErrInvalidConfig, c.Allowlist.PackageManager)
	}

	if c.Allowlist.FirewallBackend == "" {
		c.Allowlist.FirewallBackend = DefaultFirewallBackend
	}
	switch c.Allowlist.FirewallBackend {
	case "ufw", "iptables":
	default:
		return fmt.Errorf("%w: unsupported allowlist.firewall_backend %q (expected \"ufw\" or \"iptables\")", ErrInvalidConfig, c.Allowlist.FirewallBackend)
	}

	for i, svc := range c.Allowlist.AllowedServices {
		p := protocol.ReloadServiceParams{UnitName: svc}
		if err := p.Validate(); err != nil {
			return fmt.Errorf("%w: allowlist.allowed_services[%d]: %v", ErrInvalidConfig, i, err)
		}
	}
	for i, pkg := range c.Allowlist.AllowedPackages {
		p := protocol.UpdatePackageParams{PackageName: pkg, TargetVersion: "1.0.0"}
		if err := p.Validate(); err != nil {
			return fmt.Errorf("%w: allowlist.allowed_packages[%d]: %v", ErrInvalidConfig, i, err)
		}
	}
	for i, port := range c.Allowlist.AllowedFirewallPorts {
		if port == 0 {
			return fmt.Errorf("%w: allowlist.allowed_firewall_ports[%d]=0", ErrInvalidConfig, i)
		}
	}
	for i, ns := range c.Allowlist.AllowedK8sNamespaces {
		if protocol.ContainsShellMetacharacters(ns) || !reK8sLabel.MatchString(ns) {
			return fmt.Errorf("%w: allowlist.allowed_k8s_namespaces[%d]=%q must be a valid RFC 1123 DNS label", ErrInvalidConfig, i, ns)
		}
	}

	c.ClusterName = strings.TrimSpace(c.ClusterName)
	if c.ClusterName != "" {
		if protocol.ContainsShellMetacharacters(c.ClusterName) || !reK8sLabel.MatchString(c.ClusterName) {
			return fmt.Errorf("%w: cluster_name %q must be a valid RFC 1123 DNS label", ErrInvalidConfig, c.ClusterName)
		}
	}
	c.KubeNodeName = strings.TrimSpace(c.KubeNodeName)
	if c.KubeNodeName != "" && protocol.ContainsShellMetacharacters(c.KubeNodeName) {
		return fmt.Errorf("%w: kube_node_name contains forbidden characters", ErrInvalidConfig)
	}
	c.KubeAPIServer = strings.TrimRight(strings.TrimSpace(c.KubeAPIServer), "/")
	if c.KubeAPIServer != "" {
		ku, err := url.Parse(c.KubeAPIServer)
		if err != nil || ku.Scheme != "https" || ku.Hostname() == "" {
			return fmt.Errorf("%w: kube_api_server must be a valid https:// URL", ErrInvalidConfig)
		}
	}
	c.KubeTokenPath = strings.TrimSpace(c.KubeTokenPath)
	c.KubeCAPath = strings.TrimSpace(c.KubeCAPath)

	return nil
}

// PollInterval returns the configured base polling interval (defaulting to 30s).
func (c *Config) PollInterval() time.Duration {
	if c == nil || c.PollIntervalSeconds <= 0 {
		return DefaultPollInterval
	}
	return time.Duration(c.PollIntervalSeconds) * time.Second
}

// PollJitter returns the configured jitter fraction (defaulting to 0.20 when unset).
func (c *Config) PollJitter() float64 {
	if c == nil || c.PollJitterFraction <= 0 {
		return DefaultPollJitter
	}
	return c.PollJitterFraction
}
