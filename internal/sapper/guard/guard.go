// Package guard enforces sapper's local target scope allowlist, deterministic
// per-domain DNS TXT ownership verification (_vauban-verify.<domain>), and
// post-resolution DNS rebinding protection against all IANA special-use ranges
// before any network probe is allowed to execute (Invariant 4).
package guard

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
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
	ErrInvalidOwnershipToken       = errors.New("sapper/guard: ownership_txt_token secret is required")
	ErrTargetOutOfScope            = errors.New("sapper/guard: target falls outside local allowed_targets")
	ErrRawIPDisallowed             = errors.New("sapper/guard: raw IP target requires explicit allow_raw_ip_without_txt override")
	ErrOwnershipVerificationFailed = errors.New("sapper/guard: _vauban-verify DNS TXT ownership check failed")
	ErrDNSRebindingBlocked         = errors.New("sapper/guard: domain resolved to disallowed internal/special-use IP address")
)

var reDomain = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)

// specialUsePrefixes enumerates non-globally-routable IPv4 and IPv6 IANA special-use blocks
// (RFC 6890 / RFC 6598 / RFC 2544 / RFC 6052 / RFC 3056) blocked against DNS rebinding.
// Note: RFC 5737 (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) and RFC 3849 (2001:db8::/32)
// documentation prefixes are intentionally omitted so unit tests can model public routing safely.
var specialUsePrefixes = mustParsePrefixes(
	"0.0.0.0/8",      // "This host on this network" (RFC 1122)
	"10.0.0.0/8",     // Private-Use (RFC 1918)
	"100.64.0.0/10",  // Shared Address Space / CGNAT (RFC 6598)
	"127.0.0.0/8",    // Loopback (RFC 1122)
	"169.254.0.0/16", // Link-Local & Cloud IMDS (RFC 3927)
	"172.16.0.0/12",  // Private-Use (RFC 1918)
	"192.0.0.0/24",   // IETF Protocol Assignments (RFC 6890)
	"192.168.0.0/16", // Private-Use (RFC 1918)
	"198.18.0.0/15",  // Benchmarking (RFC 2544)
	"224.0.0.0/4",    // Multicast (RFC 5771)
	"240.0.0.0/4",    // Reserved Class E & Limited Broadcast (RFC 1112 / RFC 919)
	"::/96",          // Deprecated IPv4-compatible IPv6 (::a.b.c.d), ::/128, and ::1/128
	"64:ff9b::/96",   // IPv4-IPv6 Translation NAT64 Well-Known Prefix (RFC 6052)
	"64:ff9b:1::/48", // NAT64 Local-Use Translation Prefix (RFC 8215)
	"100::/64",       // Discard-Only Prefix (RFC 6666)
	"2001::/32",      // Teredo (RFC 4380)
	"2002::/16",      // 6to4 (RFC 3056)
	"fc00::/7",       // Unique-Local IPv6 (RFC 4193)
	"fe80::/10",      // Link-Local Unicast IPv6
	"ff00::/8",       // Multicast IPv6
)

func mustParsePrefixes(cidrs ...string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(cidrs))
	for _, c := range cidrs {
		out = append(out, netip.MustParsePrefix(c))
	}
	return out
}

// ComputeDomainOwnershipToken derives the deterministic per-domain DNS TXT value
// expected at _vauban-verify.<domain> using HMAC-SHA256(secret, domain).
// Publishing one domain's TXT record in public DNS never reveals the secret or
// another domain's expected verification token.
func ComputeDomainOwnershipToken(secret, domain string) string {
	normDomain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	mac := hmac.New(sha256.New, []byte(strings.TrimSpace(secret)))
	_, _ = mac.Write([]byte("vauban.dns-ownership.v1:"))
	_, _ = mac.Write([]byte(normDomain))
	sum := mac.Sum(nil)
	return "vauban-verify=" + hex.EncodeToString(sum[:16])
}

// DNSResolver abstracts DNS TXT and A/AAAA resolution for verification and testing.
type DNSResolver interface {
	LookupTXT(ctx context.Context, name string) ([]string, error)
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// Options configures a Scope & Ownership Guard.
type Options struct {
	AllowedTargets       []string
	OwnershipTXTToken    string // Local HMAC secret used to derive per-domain _vauban-verify.<domain> tokens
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
	wildcardSuffixes []string
	allowedPrefixes  []netip.Prefix
	ownershipSecret  string
	allowRawIP       bool
	resolver         DNSResolver
}

// New parses and compiles local allowed_targets (domains, *.domain wildcards, IPs, and CIDRs)
// and returns a strict Guard.
func New(opts Options) (*Guard, error) {
	if len(opts.AllowedTargets) == 0 {
		return nil, ErrEmptyAllowlist
	}
	secret := strings.TrimSpace(opts.OwnershipTXTToken)
	if secret == "" || protocol.ContainsShellMetacharacters(secret) {
		return nil, ErrInvalidOwnershipToken
	}

	res := opts.Resolver
	if res == nil {
		res = net.DefaultResolver
	}

	g := &Guard{
		exactDomains:    make(map[string]struct{}),
		ownershipSecret: secret,
		allowRawIP:      opts.AllowRawIPWithoutTXT,
		resolver:        res,
	}

	for _, rawEntry := range opts.AllowedTargets {
		entry := strings.TrimSpace(rawEntry)
		if entry == "" {
			return nil, fmt.Errorf("%w: %q", ErrInvalidAllowlistEntry, rawEntry)
		}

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
// per-domain _vauban-verify.<domain> DNS TXT ownership verification for domain targets,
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

	// 1. Verify deterministic per-domain _vauban-verify.<domain> DNS TXT ownership record.
	txtHost := OwnershipTXTPrefix + domain
	txts, err := g.resolver.LookupTXT(ctx, txtHost)
	if err != nil {
		return nil, fmt.Errorf("%w: lookup %s: %v", ErrOwnershipVerificationFailed, txtHost, err)
	}
	expectedToken := ComputeDomainOwnershipToken(g.ownershipSecret, domain)
	matchedTXT := false
	for _, record := range txts {
		trimmed := strings.TrimSpace(record)
		if subtle.ConstantTimeCompare([]byte(trimmed), []byte(expectedToken)) == 1 {
			matchedTXT = true
			break
		}
	}
	if !matchedTXT {
		return nil, fmt.Errorf("%w: no matching per-domain token found at %s", ErrOwnershipVerificationFailed, txtHost)
	}

	// 2. Resolve A/AAAA records and enforce DNS-rebinding / special-use IP protection.
	addrs, err := g.resolver.LookupNetIP(ctx, "ip", domain)
	if err != nil || len(addrs) == 0 {
		return nil, fmt.Errorf("sapper/guard: failed to resolve %q: %v", domain, err)
	}

	for _, candidate := range addrs {
		if !candidate.IsValid() {
			continue
		}
		// Unmap first: Go's net.Resolver.LookupNetIP(ctx, "ip", domain) returns IPv4 A records
		// in IPv4-mapped IPv6 form (::ffff:a.b.c.d). Unmapping converts ::ffff:a.b.c.d to
		// pure 4-byte IPv4 so public IPv4 targets pass while ::ffff:10.x/127.x/169.254.x are caught,
		// and leaves non-4in6 prefixes (NAT64 64:ff9b::/96, 6to4 2002::/16, ::/96) intact for IPv6 checks.
		ip := candidate.Unmap()
		if isNonPublicIP(ip) && !g.ipAllowed(ip) {
			return nil, fmt.Errorf("%w: %q resolved to non-public/special-use address %s", ErrDNSRebindingBlocked, domain, ip)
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

func isNonPublicIP(ip netip.Addr) bool {
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return true
	}
	for _, pfx := range specialUsePrefixes {
		if pfx.Contains(ip) {
			return true
		}
	}
	return false
}
