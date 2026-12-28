package protocol

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strings"
)

// Common validation sentinel errors returned by protocol models.
var (
	ErrInvalidIdentifier      = errors.New("protocol: invalid identifier")
	ErrInvalidHostname        = errors.New("protocol: invalid hostname or IP target")
	ErrInvalidTimestamp       = errors.New("protocol: missing or invalid timestamp")
	ErrInvalidPort            = errors.New("protocol: port must be in range 1..65535")
	ErrInvalidProtocol        = errors.New("protocol: unsupported transport protocol")
	ErrInvalidAddress         = errors.New("protocol: invalid IP address")
	ErrInvalidCIDR            = errors.New("protocol: invalid CIDR prefix")
	ErrInvalidActionType      = errors.New("protocol: unsupported remediation action type")
	ErrInvalidActionParams    = errors.New("protocol: invalid or mismatched remediation action parameters")
	ErrShellMetacharDetected  = errors.New("protocol: forbidden control or shell metacharacter detected")
	ErrInvalidNonce           = errors.New("protocol: invalid replay-protection nonce")
	ErrInvalidSignatureFormat = errors.New("protocol: missing or malformed Ed25519 signature")
)

var (
	// Strict identifier for agent IDs, job IDs, and task IDs (no spaces or shell chars).
	reIdentifier = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{1,127}$`)

	// Cryptographic nonce token (16..128 URL/hex-safe characters).
	reNonce = regexp.MustCompile(`^[a-zA-Z0-9_-]{16,128}$`)

	// RFC 1123 DNS hostname (labels 1..63 chars, total <= 253 checked separately).
	reHostname = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$`)

	// Strict systemd unit identifier (must end in an explicit unit suffix, no path traversal or leading '-').
	reSystemdUnit = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._@-]{0,127}\.(service|socket|timer|target|mount|path)$`)

	// Strict package name (must start AND end with alphanumeric to block leading CLI flags
	// like --foo and trailing apt install/remove modifiers like pkg+ or pkg-).
	rePackageName = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9.+_-]{0,125}[a-zA-Z0-9])?$`)

	// Strict package version (must start with a digit 0-9 to eliminate dnf name-version
	// subpackage ambiguity like openssl + libs-3.0, and must end with alphanumeric to block
	// trailing apt install/remove modifiers like 1.0- or 1.0+).
	rePackageVersion = regexp.MustCompile(`^[0-9]([a-zA-Z0-9.+:~_-]{0,61}[a-zA-Z0-9])?$`)

	// Strict CIDR syntax pre-check before netip.ParsePrefix validation.
	reCIDR = regexp.MustCompile(`^[0-9a-fA-F:.]+/[0-9]{1,3}$`)

	// Strict Kubernetes RFC 1123 label (namespaces, workloads, policy names).
	reK8sName = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

	// Strict Kubernetes label selector key and value.
	reK8sLabelKey   = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9._/-]{0,126}[a-zA-Z0-9])?$`)
	reK8sLabelValue = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9._-]{0,61}[a-zA-Z0-9])?$`)
)

// shellMetachars lists characters that must never appear in protocol identifiers or action parameters.
// Note: '~' is excluded here only so Debian/Ubuntu security versions (e.g., "3.0.15-1~deb12u1")
// pass pre-screening; every non-version regex still forbids '~', and rePackageVersion forbids leading '~'.
const shellMetachars = ";|&$`()<>\\'\"!*?[]{}#\n\r\t "

// ContainsShellMetacharacters reports whether s contains ASCII control characters,
// whitespace, or shell metacharacters.
func ContainsShellMetacharacters(s string) bool {
	for i := 0; i < len(s); i++ {
		b := s[i]
		if b < 0x20 || b == 0x7f {
			return true
		}
	}
	return strings.ContainsAny(s, shellMetachars)
}

// IsValidIdentifier reports whether val satisfies Vauban's strict identifier syntax
// and contains zero control or shell metacharacters.
func IsValidIdentifier(val string) bool {
	return !ContainsShellMetacharacters(val) && reIdentifier.MatchString(val)
}

func validateIdentifier(field, val string) error {
	if ContainsShellMetacharacters(val) {
		return fmt.Errorf("%w in %s", ErrShellMetacharDetected, field)
	}
	if !reIdentifier.MatchString(val) {
		return fmt.Errorf("%w: %s=%q", ErrInvalidIdentifier, field, val)
	}
	return nil
}

func validateHostname(host string) error {
	if host == "" || len(host) > 253 {
		return fmt.Errorf("%w: %q", ErrInvalidHostname, host)
	}
	if ContainsShellMetacharacters(host) {
		return fmt.Errorf("%w in hostname", ErrShellMetacharDetected)
	}
	if !reHostname.MatchString(host) {
		return fmt.Errorf("%w: %q", ErrInvalidHostname, host)
	}
	return nil
}

// validateTargetHost accepts either a valid IPv4/IPv6 literal or a valid RFC 1123 DNS hostname,
// rejecting URLs, ports, paths, and shell metacharacters.
func validateTargetHost(target string) error {
	if target == "" {
		return fmt.Errorf("%w: empty target", ErrInvalidHostname)
	}
	if ContainsShellMetacharacters(target) {
		return fmt.Errorf("%w in target_host", ErrShellMetacharDetected)
	}
	if addr, err := netip.ParseAddr(target); err == nil && addr.IsValid() {
		if addr.Zone() != "" {
			return fmt.Errorf("%w: zone identifiers not permitted in %q", ErrInvalidHostname, target)
		}
		return nil
	}
	return validateHostname(target)
}

// TransportProtocol enumerates Layer 4 transport protocols tracked in inventory and firewall rules.
type TransportProtocol string

const (
	ProtocolTCP TransportProtocol = "tcp"
	ProtocolUDP TransportProtocol = "udp"
)

// IsValid reports whether p is a recognized TransportProtocol.
func (p TransportProtocol) IsValid() bool {
	return p == ProtocolTCP || p == ProtocolUDP
}
