package guard

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

type stubResolver struct {
	txts  map[string][]string
	ips   map[string][]netip.Addr
	calls int
}

func (s *stubResolver) LookupTXT(_ context.Context, name string) ([]string, error) {
	s.calls++
	vals, ok := s.txts[name]
	if !ok {
		return nil, errors.New("NXDOMAIN")
	}
	return vals, nil
}

func (s *stubResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	s.calls++
	vals, ok := s.ips[host]
	if !ok {
		return nil, errors.New("no such host")
	}
	return vals, nil
}

func TestScopeOwnershipAndRebindingGuard(t *testing.T) {
	const hmacSecret = "vauban-site-hmac-secret-2026-abcdef"

	tokEdge := ComputeDomainOwnershipToken(hmacSecret, "edge.vauban.example.com")
	tokAPI := ComputeDomainOwnershipToken(hmacSecret, "api.vauban.example.com")

	if tokEdge == tokAPI {
		t.Fatalf("expected distinct per-domain ownership tokens, got identical %q", tokEdge)
	}

	resolver := &stubResolver{
		txts: map[string][]string{
			"_vauban-verify.edge.vauban.example.com":  {"v=spf1 -all", tokEdge},
			"_vauban-verify.api.vauban.example.com":   {tokAPI},
			"_vauban-verify.cross-copy.example.com":   {tokEdge}, // Stolen token from edge.vauban.example.com!
			"_vauban-verify.rebind-imds.example.com":  {ComputeDomainOwnershipToken(hmacSecret, "rebind-imds.example.com")},
			"_vauban-verify.rebind-priv.example.com":  {ComputeDomainOwnershipToken(hmacSecret, "rebind-priv.example.com")},
			"_vauban-verify.rebind-cgnat.example.com": {ComputeDomainOwnershipToken(hmacSecret, "rebind-cgnat.example.com")},
			"_vauban-verify.rebind-zero.example.com":  {ComputeDomainOwnershipToken(hmacSecret, "rebind-zero.example.com")},
			"_vauban-verify.rebind-bench.example.com": {ComputeDomainOwnershipToken(hmacSecret, "rebind-bench.example.com")},
			"_vauban-verify.rebind-resv.example.com":  {ComputeDomainOwnershipToken(hmacSecret, "rebind-resv.example.com")},
			"_vauban-verify.rebind-nat64.example.com": {ComputeDomainOwnershipToken(hmacSecret, "rebind-nat64.example.com")},
			"_vauban-verify.rebind-6to4.example.com":  {ComputeDomainOwnershipToken(hmacSecret, "rebind-6to4.example.com")},
		},
		ips: map[string][]netip.Addr{
			// Return IPv4 in ::ffff:a.b.c.d 4-in-6 form (exact representation produced by Go's LookupNetIP("ip", ...))
			// to verify unmapping happens BEFORE special-use checks!
			"edge.vauban.example.com":  {netip.MustParseAddr("::ffff:203.0.113.10")},
			"api.vauban.example.com":   {netip.MustParseAddr("::ffff:203.0.113.20")},
			"cross-copy.example.com":   {netip.MustParseAddr("203.0.113.30")},
			"rebind-imds.example.com":  {netip.MustParseAddr("::ffff:169.254.169.254")},
			"rebind-priv.example.com":  {netip.MustParseAddr("::ffff:10.0.0.5")},
			"rebind-cgnat.example.com": {netip.MustParseAddr("::ffff:100.64.1.10")},
			"rebind-zero.example.com":  {netip.MustParseAddr("0.1.2.3")},
			"rebind-bench.example.com": {netip.MustParseAddr("198.18.0.10")},
			"rebind-resv.example.com":  {netip.MustParseAddr("240.0.0.1")},
			"rebind-nat64.example.com": {netip.MustParseAddr("64:ff9b::10.0.0.1")},
			"rebind-6to4.example.com":  {netip.MustParseAddr("2002:0a00:0001::1")},
		},
	}

	gStrict, err := New(Options{
		AllowedTargets: []string{
			"edge.vauban.example.com",
			"*.vauban.example.com",
			"cross-copy.example.com",
			"no-txt.example.com",
			"rebind-imds.example.com",
			"rebind-priv.example.com",
			"rebind-cgnat.example.com",
			"rebind-zero.example.com",
			"rebind-bench.example.com",
			"rebind-resv.example.com",
			"rebind-nat64.example.com",
			"rebind-6to4.example.com",
			"203.0.113.0/24",
		},
		OwnershipTXTToken:    hmacSecret,
		AllowRawIPWithoutTXT: false,
		Resolver:             resolver,
	})
	if err != nil {
		t.Fatalf("guard.New: %v", err)
	}

	tests := []struct {
		name         string
		target       string
		wantAddr     string
		wantVerified bool
		wantErr      error
	}{
		{
			name:         "exact allowed domain with valid per-domain _vauban-verify TXT",
			target:       "edge.vauban.example.com",
			wantAddr:     "203.0.113.10",
			wantVerified: true,
		},
		{
			name:         "wildcard allowed subdomain with valid per-domain _vauban-verify TXT",
			target:       "api.vauban.example.com",
			wantAddr:     "203.0.113.20",
			wantVerified: true,
		},
		{
			name:    "rejects third-party domain outside allowed_targets",
			target:  "unowned-thirdparty.org",
			wantErr: ErrTargetOutOfScope,
		},
		{
			name:    "rejects third-party IP outside allowed_targets CIDR",
			target:  "198.51.100.42",
			wantErr: ErrTargetOutOfScope,
		},
		{
			name:    "rejects allowed domain missing _vauban-verify TXT record",
			target:  "no-txt.example.com",
			wantErr: ErrOwnershipVerificationFailed,
		},
		{
			name:    "rejects token copied from another domain (per-domain HMAC binding)",
			target:  "cross-copy.example.com",
			wantErr: ErrOwnershipVerificationFailed,
		},
		{
			name:    "blocks DNS rebinding to 169.254.169.254 cloud metadata IP",
			target:  "rebind-imds.example.com",
			wantErr: ErrDNSRebindingBlocked,
		},
		{
			name:    "blocks DNS rebinding to 10.0.0.5 private RFC1918 IP",
			target:  "rebind-priv.example.com",
			wantErr: ErrDNSRebindingBlocked,
		},
		{
			name:    "blocks DNS rebinding to 100.64.0.0/10 CGNAT",
			target:  "rebind-cgnat.example.com",
			wantErr: ErrDNSRebindingBlocked,
		},
		{
			name:    "blocks DNS rebinding to 0.0.0.0/8",
			target:  "rebind-zero.example.com",
			wantErr: ErrDNSRebindingBlocked,
		},
		{
			name:    "blocks DNS rebinding to 198.18.0.0/15 benchmarking range",
			target:  "rebind-bench.example.com",
			wantErr: ErrDNSRebindingBlocked,
		},
		{
			name:    "blocks DNS rebinding to 240.0.0.0/4 Class E reserved range",
			target:  "rebind-resv.example.com",
			wantErr: ErrDNSRebindingBlocked,
		},
		{
			name:    "blocks DNS rebinding to 64:ff9b::/96 NAT64 translation prefix",
			target:  "rebind-nat64.example.com",
			wantErr: ErrDNSRebindingBlocked,
		},
		{
			name:    "blocks DNS rebinding to 2002::/16 6to4 prefix",
			target:  "rebind-6to4.example.com",
			wantErr: ErrDNSRebindingBlocked,
		},
		{
			name:    "blocks raw IP in allowed CIDR when allow_raw_ip_without_txt is false",
			target:  "203.0.113.15",
			wantErr: ErrRawIPDisallowed,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			auth, err := gStrict.Authorize(context.Background(), tc.target)
			if tc.wantErr != nil {
				if err == nil || !errors.Is(err, tc.wantErr) {
					t.Fatalf("Authorize(%q) error = %v, want %v", tc.target, err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("Authorize(%q) unexpected error: %v", tc.target, err)
			}
			if auth.DialAddr.String() != tc.wantAddr || auth.OwnershipVerified != tc.wantVerified {
				t.Fatalf("Authorize(%q) = %+v, want addr=%s verified=%v", tc.target, auth, tc.wantAddr, tc.wantVerified)
			}
		})
	}
}

// TestGuardWithRealGoNetResolver exercises Go's real *net.Resolver (LookupTXT + LookupNetIP("ip", ...))
// against a local RFC 1035 UDP DNS server returning a public IPv4 A record (203.0.113.44),
// proving real-resolver IPv4-in-IPv6 unmapping works end-to-end.
func TestGuardWithRealGoNetResolver(t *testing.T) {
	const secret = "real-resolver-hmac-secret"
	const domain = "realdns.vauban.example.com"
	expectedTXT := ComputeDomainOwnershipToken(secret, domain)

	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket UDP: %v", err)
	}
	defer pc.Close()

	go serveMinimalDNS(pc, map[string]string{
		"_vauban-verify." + domain + ".": expectedTXT,
	}, map[string][4]byte{
		domain + ".": {203, 0, 113, 44},
	})

	dnsAddr := pc.LocalAddr().String()
	realResolver := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "udp", dnsAddr)
		},
	}

	g, err := New(Options{
		AllowedTargets:    []string{domain},
		OwnershipTXTToken: secret,
		Resolver:          realResolver,
	})
	if err != nil {
		t.Fatalf("guard.New: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	auth, err := g.Authorize(ctx, domain)
	if err != nil {
		t.Fatalf("Authorize(%q) with real *net.Resolver failed: %v", domain, err)
	}
	if auth.DialAddr.String() != "203.0.113.44" || !auth.OwnershipVerified || auth.DialAddr.Is4In6() {
		t.Fatalf("unexpected AuthorizedTarget from real *net.Resolver: %+v", auth)
	}
}

// serveMinimalDNS responds to standard DNS Class IN Type A (1), AAAA (28), and TXT (16) queries.
func serveMinimalDNS(pc net.PacketConn, txtRecords map[string]string, aRecords map[string][4]byte) {
	buf := make([]byte, 512)
	for {
		n, clientAddr, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		if n < 12 {
			continue
		}
		req := buf[:n]
		id := binary.BigEndian.Uint16(req[0:2])
		qdCount := binary.BigEndian.Uint16(req[4:6])
		if qdCount == 0 {
			continue
		}

		// Parse first QNAME.
		offset := 12
		var labels []string
		bad := false
		for {
			if offset >= len(req) {
				bad = true
				break
			}
			l := int(req[offset])
			offset++
			if l == 0 {
				break
			}
			if offset+l > len(req) {
				bad = true
				break
			}
			labels = append(labels, string(req[offset:offset+l]))
			offset += l
		}
		if bad || offset+4 > len(req) {
			continue
		}
		qType := binary.BigEndian.Uint16(req[offset : offset+2])
		qEnd := offset + 4
		qName := strings.ToLower(strings.Join(labels, ".")) + "."

		resp := make([]byte, 12, 256)
		binary.BigEndian.PutUint16(resp[0:2], id)
		binary.BigEndian.PutUint16(resp[2:4], 0x8180) // QR=1, RD=1, RA=1, NOERROR
		binary.BigEndian.PutUint16(resp[4:6], 1)      // QDCOUNT=1
		resp = append(resp, req[12:qEnd]...)

		switch qType {
		case 16: // TXT
			if txt, ok := txtRecords[qName]; ok {
				binary.BigEndian.PutUint16(resp[6:8], 1) // ANCOUNT=1
				resp = append(resp, 0xc0, 0x0c)          // Name pointer to offset 12
				resp = appendUint16(resp, 16)            // TYPE TXT
				resp = appendUint16(resp, 1)             // CLASS IN
				resp = appendUint32(resp, 60)            // TTL
				resp = appendUint16(resp, uint16(1+len(txt)))
				resp = append(resp, byte(len(txt)))
				resp = append(resp, []byte(txt)...)
			}
		case 1: // A
			if ip4, ok := aRecords[qName]; ok {
				binary.BigEndian.PutUint16(resp[6:8], 1) // ANCOUNT=1
				resp = append(resp, 0xc0, 0x0c)
				resp = appendUint16(resp, 1)  // TYPE A
				resp = appendUint16(resp, 1)  // CLASS IN
				resp = appendUint32(resp, 60) // TTL
				resp = appendUint16(resp, 4)
				resp = append(resp, ip4[:]...)
			}
		case 28: // AAAA -> NODATA (ANCOUNT=0, NOERROR)
		}
		_, _ = pc.WriteTo(resp, clientAddr)
	}
}

func appendUint16(b []byte, v uint16) []byte {
	var tmp [2]byte
	binary.BigEndian.PutUint16(tmp[:], v)
	return append(b, tmp[:]...)
}

func appendUint32(b []byte, v uint32) []byte {
	var tmp [4]byte
	binary.BigEndian.PutUint32(tmp[:], v)
	return append(b, tmp[:]...)
}
