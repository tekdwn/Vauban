// Package guard enforces sapper's local target scope allowlist, DNS TXT ownership
// verification (_vauban-verify.<domain>), and post-resolution DNS rebinding protection
// before any network probe is allowed to execute (Invariant 4).
package guard

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strings"

	"github.com/tekdwn/Vauban/pkg/protocol"
)

// OwnershipTXTPrefix is prepended to domain targets for DNS TXT verification lookups.
const OwnershipTXTPrefix = "_vauban-verify."

// Sentinel errors returned by Guard.
var (
	ErrEmptyAllowlist              = errors.New("sapper/guard: allowed_targets cannot be empty")
	ErrInvalidAllowlistEntry       = errors.New("sapper/guard: invalid entry in allowed_targets")
	ErrInvalidOwnershipToken       = errors.New("sapper/guard: ownership_txt_token is required")
	ErrTargetOutOfScope            = errors.New("sapper/guard: target falls outside local allowed_targets")
	ErrRawIPDisallowed             = errors.New("sapper/guard: raw IP target requires explicit allow_raw_ip_without_txt override")
	ErrOwnershipVerificationFailed = errors.New("sapper/guard: _vauban-verify DNS TXT ownership check failed")
	ErrDNSRebindingBlocked         = errors.New("sapper/guard: domain resolved to disallowed internal/non-public IP address")
)

var reDomain = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)

// DNSResolver abstracts DNS TXT and A/AAAA resolution for verification and testing.
type DNSResolver interface {
	LookupTXT(ctx context.Context, name string) ([]string, error)
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// Options configures a Scope & Ownership Guard.
type Options struct {
	AllowedTargets       []string
	OwnershipTXTToken    string
	AllowRawIPWithoutTXT bool
	Resolver             DNSResolver // Defaults to net.DefaultResolver
}

// AuthorizedTarget represents a pre-verified target and its pinned dial IP address
// (mitigating TOCTOU DNS rebinding between verification and probe dialing).
type AuthorizedTarget struct {
	TargetHost        string
	DialAddr          netip.Addr
	IsDomain          bool
	OwnershipVerified bool
}

// Guard validates PerimeterAuditJob targets against local scope and DNS TXT ownership proof.
type Guard struct {
	exactDomains     map[string]struct{}
	wildcardSuffixes []string // e.g., ".vauban.example.com" from "*.vauban.example.com"
	allowedPrefixes  []netip.Prefix
	ownershipToken   string
	allowRawIP       bool
	resolver         DNSResolver
}

// New parses and compiles local allowed_targets (domains, *.domain wildcards, IPs, and CIDRs)
// and returns a strict Guard.
func New(opts Options) (*Guard, error) {
	if len(opts.AllowedTargets) == 0 {
		return nil, ErrEmptyAllowlist
	}
	token := strings.TrimSpace(opts.OwnershipTXTToken)
	if token == "" || protocol.ContainsShellMetacharacters(token) {
		return nil, ErrInvalidOwnershipToken
	}

	res := opts.Resolver
	if res == nil {
		res = net.DefaultResolver
	}

	g := &Guard{
		exactDomains:   make(map[string]struct{}),
		ownershipToken: token,
		allowRawIP:     opts.AllowRawIPWithoutTXT,
		resolver:       res,
	}

	for _, rawEntry := range opts.AllowedTargets {
		entry := strings.TrimSpace(rawEntry)
		if entry == "" {
			return nil, fmt.Errorf("%w: %q", ErrInvalidAllowlistEntry, rawEntry)
		}

		// Allow "*.domain.tld" wildcard subdomain entries while still forbidding '*' or
		// any shell metacharacter anywhere in the base domain or CIDR.
		if strings.HasPrefix(entry, "*.") {
			base := strings.TrimSuffix(strings.ToLower(strings.TrimPrefix(entry, "*.")), ".")
			if protocol.ContainsShellMetacharacters(base) || len(base) > 251 || !reDomain.MatchString(base) {
				return nil, fmt.Errorf("%w: invalid wildcard domain %q", ErrInvalidAllowlistEntry, rawEntry)
			}
			g.wildcardSuffixes = append(g.wildcardSuffixes, "."+base)
			continue
		}

		if protocol.ContainsShellMetacharacters(entry) {
			return nil, fmt.Errorf("%w: %q", ErrInvalidAllowlistEntry, rawEntry)
		}

		// 1. CIDR prefix (e.g., "203.0.113.0/24" or "127.0.0.1/32").
		if strings.Contains(entry, "/") {
			pfx, err := netip.ParsePrefix(entry)
			if err != nil || !pfx.IsValid() || pfx.Masked() != pfx {
				return nil, fmt.Errorf("%w: non-canonical or invalid CIDR %q", ErrInvalidAllowlistEntry, rawEntry)
			}
			g.allowedPrefixes = append(g.allowedPrefixes, pfx)
			continue
		}

		// 2. Single IP literal -> normalize to /32 or /128 prefix.
		if addr, err := netip.ParseAddr(entry); err == nil && addr.IsValid() && addr.Zone() == "" {
			unmapped := addr.Unmap()
			pfx := netip.PrefixFrom(unmapped, unmapped.BitLen())
			g.allowedPrefixes = append(g.allowedPrefixes, pfx)
			continue
		}

		// 3. Exact FQDN.
		lower := strings.TrimSuffix(strings.ToLower(entry), ".")
		if len(lower) > 253 || !reDomain.MatchString(lower) {
			return nil, fmt.Errorf("%w: invalid domain %q", ErrInvalidAllowlistEntry, rawEntry)
		}
		g.exactDomains[lower] = struct{}{}
	}

	return g, nil
}

// Authorize verifies that rawTarget is within local allowed_targets, performs
// _vauban-verify.<domain> DNS TXT ownership verification for domain targets,
// and resolves & pins a safe destination IP address.
func (g *Guard) Authorize(ctx context.Context, rawTarget string) (*AuthorizedTarget, error) {
	target := strings.TrimSpace(rawTarget)
	if target == "" || protocol.ContainsShellMetacharacters(target) {
		return nil, fmt.Errorf("%w: %q", ErrTargetOutOfScope, rawTarget)
	}

	// Branch A: Raw IP target.
	if addr, err := netip.ParseAddr(target); err == nil && addr.IsValid() {
		if addr.Zone() != "" {
			return nil, fmt.Errorf("%w: IPv6 zone not permitted in %q", ErrTargetOutOfScope, rawTarget)
		}
		unmapped := addr.Unmap()
		if !g.ipAllowed(unmapped) {
			return nil, fmt.Errorf("%w: IP %s is not in allowed_targets", ErrTargetOutOfScope, unmapped)
		}
		if !g.allowRawIP {
			return nil, fmt.Errorf("%w: target %s", ErrRawIPDisallowed, unmapped)
		}
		return &AuthorizedTarget{
			TargetHost:        unmapped.String(),
			DialAddr:          unmapped,
			IsDomain:          false,
			OwnershipVerified: false,
		}, nil
	}

	// Branch B: Domain target.
	domain := strings.TrimSuffix(strings.ToLower(target), ".")
	if !g.domainAllowed(domain) {
		return nil, fmt.Errorf("%w: domain %q is not in allowed_targets", ErrTargetOutOfScope, domain)
	}

	// 1. Verify _vauban-verify.<domain> DNS TXT ownership record before resolving or probing.
	txtHost := OwnershipTXTPrefix + domain
	txts, err := g.resolver.LookupTXT(ctx, txtHost)
	if err != nil {
		return nil, fmt.Errorf("%w: lookup %s: %v", ErrOwnershipVerificationFailed, txtHost, err)
	}
	matchedTXT := false
	for _, record := range txts {
		if strings.TrimSpace(record) == g.ownershipToken {
			matchedTXT = true
			break
		}
	}
	if !matchedTXT {
		return nil, fmt.Errorf("%w: no matching token found at %s", ErrOwnershipVerificationFailed, txtHost)
	}

	// 2. Resolve A/AAAA records and enforce DNS-rebinding / internal-IP protection.
	addrs, err := g.resolver.LookupNetIP(ctx, "ip", domain)
	if err != nil || len(addrs) == 0 {
		return nil, fmt.Errorf("sapper/guard: failed to resolve %q: %v", domain, err)
	}

	for _, candidate := range addrs {
		ip := candidate.Unmap()
		if !ip.IsValid() {
			continue
		}
		// Block DNS rebinding to loopback, RFC1918 private, link-local (169.254.169.254 cloud IMDS),
		// multicast, or unspecified addresses UNLESS explicitly allowlisted in local CIDRs.
		if isNonPublicIP(ip) && !g.ipAllowed(ip) {
			return nil, fmt.Errorf("%w: %q resolved to non-public address %s", ErrDNSRebindingBlocked, domain, ip)
		}
		return &AuthorizedTarget{
			TargetHost:        domain,
			DialAddr:          ip,
			IsDomain:          true,
			OwnershipVerified: true,
		}, nil
	}

	return nil, fmt.Errorf("sapper/guard: no usable IP address resolved for %q", domain)
}

func (g *Guard) domainAllowed(domain string) bool {
	if _, ok := g.exactDomains[domain]; ok {
		return true
	}
	for _, suffix := range g.wildcardSuffixes {
		// "*.example.com" (suffix ".example.com") matches "a.example.com" and "b.a.example.com".
		if strings.HasSuffix(domain, suffix) && len(domain) > len(suffix) {
			return true
		}
	}
	return false
}

func (g *Guard) ipAllowed(ip netip.Addr) bool {
	for _, pfx := range g.allowedPrefixes {
		if pfx.Contains(ip) {
			return true
		}
	}
	return false
}

// isNonPublicIP reports whether ip is loopback, private (RFC1918/ULA), link-local
// (including 169.254.169.254 cloud metadata), multicast, or unspecified.
func isNonPublicIP(ip netip.Addr) bool {
	return ip.IsLoopback() ||
		ip.IsPrivate() ||
		ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() ||
		ip.IsMulticast() ||
		ip.IsUnspecified()
}
