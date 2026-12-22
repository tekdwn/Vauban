package guard

import (
	"context"
	"errors"
	"net/netip"
	"testing"
)

type stubResolver struct {
	txts map[string][]string
	ips  map[string][]netip.Addr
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

func TestScopeAndOwnershipGuard(t *testing.T) {
	const expectedToken = "vauban-site-verify-2026-abcdef"

	resolver := &stubResolver{
		txts: map[string][]string{
			"_vauban-verify.edge.vauban.example.com": {"v=spf1 -all", expectedToken},
			"_vauban-verify.api.vauban.example.com":  {expectedToken},
			"_vauban-verify.wrongtoken.example.com":  {"wrong-token-value"},
			"_vauban-verify.rebind-imds.example.com": {expectedToken},
			"_vauban-verify.rebind-priv.example.com": {expectedToken},
		},
		ips: map[string][]netip.Addr{
			"edge.vauban.example.com": {netip.MustParseAddr("203.0.113.10")},
			"api.vauban.example.com":  {netip.MustParseAddr("203.0.113.20")},
			"rebind-imds.example.com": {netip.MustParseAddr("169.254.169.254")}, // Cloud metadata SSRF!
			"rebind-priv.example.com": {netip.MustParseAddr("10.0.0.5")},        // Internal RFC1918!
		},
	}

	gStrict, err := New(Options{
		AllowedTargets: []string{
			"edge.vauban.example.com",
			"*.vauban.example.com",
			"wrongtoken.example.com",
			"no-txt.example.com",
			"rebind-imds.example.com",
			"rebind-priv.example.com",
			"203.0.113.0/24",
		},
		OwnershipTXTToken:    expectedToken,
		AllowRawIPWithoutTXT: false,
		Resolver:             resolver,
	})
	if err != nil {
		t.Fatalf("guard.New: %v", err)
	}

	tests := []struct {
		name          string
		target        string
		wantAddr      string
		wantVerified  bool
		wantErr       error
	}{
		{
			name:         "exact allowed domain with valid _vauban-verify TXT",
			target:       "edge.vauban.example.com",
			wantAddr:     "203.0.113.10",
			wantVerified: true,
		},
		{
			name:         "wildcard allowed subdomain with valid _vauban-verify TXT",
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
			name:    "rejects allowed domain with mismatched _vauban-verify TXT token",
			target:  "wrongtoken.example.com",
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

	// Explicit raw IP lab/test override permits raw IP inside allowed CIDR while still rejecting out-of-scope IPs.
	gLab, err := New(Options{
		AllowedTargets:       []string{"203.0.113.0/24"},
		OwnershipTXTToken:    expectedToken,
		AllowRawIPWithoutTXT: true,
		Resolver:             resolver,
	})
	if err != nil {
		t.Fatalf("guard.New lab: %v", err)
	}
	authIP, err := gLab.Authorize(context.Background(), "203.0.113.15")
	if err != nil {
		t.Fatalf("Authorize raw IP with explicit override failed: %v", err)
	}
	if authIP.OwnershipVerified || authIP.DialAddr.String() != "203.0.113.15" {
		t.Fatalf("unexpected raw IP AuthorizedTarget: %+v", authIP)
	}
	if _, err := gLab.Authorize(context.Background(), "198.51.100.1"); !errors.Is(err, ErrTargetOutOfScope) {
		t.Fatalf("expected out-of-scope IP rejection even with raw IP override, got %v", err)
	}
}
