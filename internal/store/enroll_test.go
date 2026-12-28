package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tekdwn/Vauban/pkg/protocol"
)

func testTokenHash(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func TestEnrollmentTokensHashStorageAndAtomicConsume(t *testing.T) {
	ctx := context.Background()
	st, err := Open(":memory:")
	if err != nil {
		t.Fatalf("Open(:memory:): %v", err)
	}
	defer st.Close()

	now := time.Date(2026, 12, 28, 2, 0, 0, 0, time.UTC)

	// 1. Raw token rejected if accidentally passed as tokenHash.
	badTok := protocol.EnrollmentToken{
		TokenID:   "tok-raw-reject",
		Role:      "role:starfort",
		Platform:  protocol.EnrollPlatformLinux,
		ReadOnly:  true,
		MaxUses:   1,
		ExpiresAt: now.Add(time.Hour),
		CreatedAt: now,
	}
	if err := st.InsertEnrollmentToken(ctx, badTok, "vbn_not_a_sha256_hex_digest_at_all"); err == nil {
		t.Fatalf("expected raw non-SHA256 tokenHash to be rejected")
	}

	// 2. Single-use token: insert with RawToken populated on input struct, verify RawToken is NEVER persisted.
	rawSingle := "vbn_singleUseSecretTokenValue1234567890abcdef"
	hashSingle := testTokenHash(rawSingle)
	singleTok := protocol.EnrollmentToken{
		TokenID:              "tok-single-01",
		Role:                 "role:starfort",
		Platform:             protocol.EnrollPlatformLinux,
		AgentIDPrefix:        "prod",
		ReadOnly:             false,
		AllowedServices:      []string{"nginx.service"},
		AllowedPackages:      []string{"openssl"},
		AllowedFirewallPorts: []uint16{9090},
		ExternalTarget:       "edge.vauban.example.com",
		IntendedPublicPorts:  []uint16{443},
		MaxUses:              1,
		Uses:                 0,
		ExpiresAt:            now.Add(30 * time.Minute),
		CreatedAt:            now,
		RawToken:             rawSingle,
	}
	if err := st.InsertEnrollmentToken(ctx, singleTok, hashSingle); err != nil {
		t.Fatalf("InsertEnrollmentToken(single): %v", err)
	}

	// Verify directly in SQLite table that rawSingle does not appear in any column.
	var storedHash string
	if err := st.db.QueryRowContext(ctx, `SELECT token_hash FROM enrollment_tokens WHERE token_id = ?`, singleTok.TokenID).Scan(&storedHash); err != nil {
		t.Fatalf("query stored token_hash: %v", err)
	}
	if storedHash != hashSingle || strings.Contains(storedHash, rawSingle) {
		t.Fatalf("unexpected stored token_hash %q (expected %q)", storedHash, hashSingle)
	}

	gotByID, err := st.GetEnrollmentToken(ctx, singleTok.TokenID)
	if err != nil {
		t.Fatalf("GetEnrollmentToken: %v", err)
	}
	if gotByID.RawToken != "" {
		t.Fatalf("GetEnrollmentToken exposed RawToken: %q", gotByID.RawToken)
	}
	if gotByID.ReadOnly || len(gotByID.AllowedServices) != 1 || gotByID.ExternalTarget != "edge.vauban.example.com" {
		t.Fatalf("unexpected token metadata: %+v", gotByID)
	}

	gotByHash, err := st.GetEnrollmentTokenByHash(ctx, hashSingle)
	if err != nil || gotByHash.TokenID != singleTok.TokenID || gotByHash.RawToken != "" {
		t.Fatalf("GetEnrollmentTokenByHash failed: tok=%+v err=%v", gotByHash, err)
	}

	// Consume single-use token: 1st succeeds, 2nd fails with ErrEnrollmentTokenExhausted.
	consumed1, err := st.ConsumeEnrollmentToken(ctx, hashSingle, now.Add(time.Minute))
	if err != nil {
		t.Fatalf("ConsumeEnrollmentToken 1st use: %v", err)
	}
	if consumed1.Uses != 1 || consumed1.RawToken != "" {
		t.Fatalf("expected uses=1 and empty RawToken, got %+v", consumed1)
	}
	if _, err := st.ConsumeEnrollmentToken(ctx, hashSingle, now.Add(2*time.Minute)); !errors.Is(err, ErrEnrollmentTokenExhausted) {
		t.Fatalf("expected ErrEnrollmentTokenExhausted on 2nd use, got %v", err)
	}

	// 3. Multi-use token under concurrent race: MaxUses=5 allows exactly 5 consumes and rejects the rest.
	rawMulti := "vbn_multiUseKubernetesDaemonSetToken1234567890"
	hashMulti := testTokenHash(rawMulti)
	multiTok := protocol.EnrollmentToken{
		TokenID:              "tok-multi-k8s",
		Role:                 "role:starfort",
		Platform:             protocol.EnrollPlatformKubernetes,
		ClusterName:          "prod-eu-west",
		ReadOnly:             false,
		AllowedK8sNamespaces: []string{"payments", "checkout"},
		MaxUses:              5,
		ExpiresAt:            now.Add(time.Hour),
		CreatedAt:            now.Add(time.Second),
	}
	if err := st.InsertEnrollmentToken(ctx, multiTok, hashMulti); err != nil {
		t.Fatalf("InsertEnrollmentToken(multi): %v", err)
	}

	var successes atomic.Int32
	var exhausted atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, cErr := st.ConsumeEnrollmentToken(ctx, hashMulti, now.Add(5*time.Minute))
			if cErr == nil {
				successes.Add(1)
			} else if errors.Is(cErr, ErrEnrollmentTokenExhausted) {
				exhausted.Add(1)
			} else {
				t.Errorf("unexpected ConsumeEnrollmentToken error: %v", cErr)
			}
		}()
	}
	wg.Wait()
	if successes.Load() != 5 || exhausted.Load() != 7 {
		t.Fatalf("expected 5 successes and 7 exhausted errors, got successes=%d exhausted=%d", successes.Load(), exhausted.Load())
	}

	// 4. Expired token rejected with ErrEnrollmentTokenExpired.
	rawExpired := "vbn_expiredEnrollmentTokenValue1234567890abcde"
	hashExpired := testTokenHash(rawExpired)
	expTok := protocol.EnrollmentToken{
		TokenID:   "tok-expired-01",
		Role:      "role:sapper",
		Platform:  protocol.EnrollPlatformDocker,
		ReadOnly:  true,
		MaxUses:   3,
		ExpiresAt: now.Add(10 * time.Minute),
		CreatedAt: now.Add(2 * time.Second),
	}
	if err := st.InsertEnrollmentToken(ctx, expTok, hashExpired); err != nil {
		t.Fatalf("InsertEnrollmentToken(expired): %v", err)
	}
	// Boundary check: now == expires_at must also be rejected (requires now < expires_at).
	if _, err := st.ConsumeEnrollmentToken(ctx, hashExpired, now.Add(10*time.Minute)); !errors.Is(err, ErrEnrollmentTokenExpired) {
		t.Fatalf("expected ErrEnrollmentTokenExpired at exact expiry boundary, got %v", err)
	}

	// 5. Revoked token rejected with ErrEnrollmentTokenRevoked.
	rawRevoked := "vbn_revokedEnrollmentTokenValue1234567890abcde"
	hashRevoked := testTokenHash(rawRevoked)
	revTok := protocol.EnrollmentToken{
		TokenID:   "tok-revoked-01",
		Role:      "role:sapper",
		Platform:  protocol.EnrollPlatformLinux,
		ReadOnly:  true,
		MaxUses:   5,
		ExpiresAt: now.Add(time.Hour),
		CreatedAt: now.Add(3 * time.Second),
	}
	if err := st.InsertEnrollmentToken(ctx, revTok, hashRevoked); err != nil {
		t.Fatalf("InsertEnrollmentToken(revoked): %v", err)
	}
	if err := st.RevokeEnrollmentToken(ctx, revTok.TokenID); err != nil {
		t.Fatalf("RevokeEnrollmentToken: %v", err)
	}
	if _, err := st.ConsumeEnrollmentToken(ctx, hashRevoked, now.Add(time.Minute)); !errors.Is(err, ErrEnrollmentTokenRevoked) {
		t.Fatalf("expected ErrEnrollmentTokenRevoked, got %v", err)
	}
	if err := st.RevokeEnrollmentToken(ctx, "tok-does-not-exist"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound revoking missing token, got %v", err)
	}

	// 6. Unknown hash rejected with ErrEnrollmentTokenInvalid.
	if _, err := st.ConsumeEnrollmentToken(ctx, testTokenHash("vbn_unknown_token_1234567890"), now); !errors.Is(err, ErrEnrollmentTokenInvalid) {
		t.Fatalf("expected ErrEnrollmentTokenInvalid for unknown hash, got %v", err)
	}
	if _, err := st.ConsumeEnrollmentToken(ctx, "not-even-hex", now); !errors.Is(err, ErrEnrollmentTokenInvalid) {
		t.Fatalf("expected ErrEnrollmentTokenInvalid for malformed hash, got %v", err)
	}

	// 7. ListEnrollmentTokens returns newest-first and never populates RawToken.
	listed, err := st.ListEnrollmentTokens(ctx)
	if err != nil {
		t.Fatalf("ListEnrollmentTokens: %v", err)
	}
	if len(listed) != 4 {
		t.Fatalf("expected 4 listed tokens, got %d", len(listed))
	}
	if listed[0].TokenID != "tok-revoked-01" || listed[3].TokenID != "tok-single-01" {
		t.Fatalf("expected newest-first ordering, got %s .. %s", listed[0].TokenID, listed[3].TokenID)
	}
	for _, lt := range listed {
		if lt.RawToken != "" {
			t.Fatalf("ListEnrollmentTokens leaked RawToken on %s: %q", lt.TokenID, lt.RawToken)
		}
	}
}
