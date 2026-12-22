package crypto

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"slices"
	"sync"
	"time"

	"github.com/tekdwn/Vauban/pkg/protocol"
)

const (
	// RemediationSigningSchema domain-separates canonical JSON signatures for starfort tasks.
	RemediationSigningSchema = "vauban.remediation.v1"

	DefaultMaxClockSkew = 1 * time.Minute
	DefaultMaxTaskTTL   = 24 * time.Hour
)

// Sentinel errors returned by Ed25519 signing and remediation task verification.
var (
	ErrInvalidEd25519Key  = errors.New("crypto: invalid Ed25519 key")
	ErrInvalidSignature   = errors.New("crypto: Ed25519 signature verification failed")
	ErrTaskExpired        = errors.New("crypto: remediation task has expired")
	ErrTaskIssuedInFuture = errors.New("crypto: remediation task issued_at exceeds allowed clock skew")
	ErrTaskTTLExceeded    = errors.New("crypto: remediation task TTL exceeds policy maximum")
	ErrTaskReplayed       = errors.New("crypto: remediation task nonce or task_id replay detected")
	ErrAgentIDMismatch    = errors.New("crypto: remediation task target_agent_id does not match this agent")
	ErrCanonicalJSON      = errors.New("crypto: failed to serialize canonical JSON")
)

// GenerateEd25519KeyPair generates a new Ed25519 public/private keypair for offline
// administrative signing of starfort remediation tasks.
func GenerateEd25519KeyPair() (ed25519.PublicKey, ed25519.PrivateKey, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("crypto: generate Ed25519 keypair: %w", err)
	}
	return pub, priv, nil
}

// EncodeEd25519PublicKeyPEM marshals an Ed25519 public key into standard PKIX PEM format.
func EncodeEd25519PublicKeyPEM(pub ed25519.PublicKey) ([]byte, error) {
	if len(pub) != ed25519.PublicKeySize {
		return nil, ErrInvalidEd25519Key
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, fmt.Errorf("crypto: marshal Ed25519 public key: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), nil
}

// ParseEd25519PublicKeyPEM parses a PKIX PEM-encoded Ed25519 public key.
func ParseEd25519PublicKeyPEM(pemBytes []byte) (ed25519.PublicKey, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil || block.Type != "PUBLIC KEY" {
		return nil, ErrInvalidEd25519Key
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidEd25519Key, err)
	}
	pub, ok := parsed.(ed25519.PublicKey)
	if !ok || len(pub) != ed25519.PublicKeySize {
		return nil, ErrInvalidEd25519Key
	}
	return pub, nil
}

// EncodeEd25519PrivateKeyPEM marshals an Ed25519 private key into PKCS#8 PEM format.
func EncodeEd25519PrivateKeyPEM(priv ed25519.PrivateKey) ([]byte, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, ErrInvalidEd25519Key
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, fmt.Errorf("crypto: marshal Ed25519 private key: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

// ParseEd25519PrivateKeyPEM parses a PKCS#8 PEM-encoded Ed25519 private key.
func ParseEd25519PrivateKeyPEM(pemBytes []byte) (ed25519.PrivateKey, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil || block.Type != "PRIVATE KEY" {
		return nil, ErrInvalidEd25519Key
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidEd25519Key, err)
	}
	priv, ok := parsed.(ed25519.PrivateKey)
	if !ok || len(priv) != ed25519.PrivateKeySize {
		return nil, ErrInvalidEd25519Key
	}
	return priv, nil
}

// GenerateNonce creates a 128-bit cryptographically random hex nonce suitable for
// SignedRemediationTask replay mitigation.
func GenerateNonce() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("crypto: generate random nonce: %w", err)
	}
	return hex.EncodeToString(b[:]), nil
}

// CanonicalizeJSON converts an arbitrary Go value or raw JSON byte slice into a
// deterministic, compact, lexicographically key-sorted JSON representation suitable
// for cryptographic signing and verification.
func CanonicalizeJSON(v any) ([]byte, error) {
	if v == nil {
		return nil, fmt.Errorf("%w: nil payload", ErrCanonicalJSON)
	}

	var raw []byte
	switch val := v.(type) {
	case []byte:
		raw = val
	case json.RawMessage:
		raw = val
	default:
		var err error
		raw, err = json.Marshal(v)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrCanonicalJSON, err)
		}
	}

	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var parsed any
	if err := dec.Decode(&parsed); err != nil {
		return nil, fmt.Errorf("%w: decode JSON: %v", ErrCanonicalJSON, err)
	}
	// Reject trailing garbage or multiple concatenated JSON values.
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%w: unexpected trailing JSON data", ErrCanonicalJSON)
	}

	var out bytes.Buffer
	if err := writeCanonicalValue(&out, parsed); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

func writeCanonicalValue(buf *bytes.Buffer, v any) error {
	switch val := v.(type) {
	case nil:
		buf.WriteString("null")
		return nil
	case bool:
		if val {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
		return nil
	case json.Number:
		// Ensure number token is syntactically valid and normalize -0 to 0.
		s := val.String()
		if s == "-0" {
			s = "0"
		}
		buf.WriteString(s)
		return nil
	case string:
		return writeCanonicalString(buf, val)
	case []any:
		buf.WriteByte('[')
		for i, elem := range val {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeCanonicalValue(buf, elem); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
		return nil
	case map[string]any:
		keys := make([]string, 0, len(val))
		for k := range val {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		buf.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeCanonicalString(buf, k); err != nil {
				return err
			}
			buf.WriteByte(':')
			if err := writeCanonicalValue(buf, val[k]); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
		return nil
	default:
		return fmt.Errorf("%w: unsupported JSON value type %T", ErrCanonicalJSON, v)
	}
}

func writeCanonicalString(buf *bytes.Buffer, s string) error {
	var tmp bytes.Buffer
	enc := json.NewEncoder(&tmp)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(s); err != nil {
		return fmt.Errorf("%w: encode string: %v", ErrCanonicalJSON, err)
	}
	encoded := bytes.TrimSuffix(tmp.Bytes(), []byte{'\n'})
	buf.Write(encoded)
	return nil
}

// SignCanonicalJSON canonicalizes payload and signs the canonical JSON bytes with priv.
func SignCanonicalJSON(priv ed25519.PrivateKey, payload any) ([]byte, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, ErrInvalidEd25519Key
	}
	canonical, err := CanonicalizeJSON(payload)
	if err != nil {
		return nil, err
	}
	return ed25519.Sign(priv, canonical), nil
}

// VerifyCanonicalJSON canonicalizes payload and checks signature against pub.
func VerifyCanonicalJSON(pub ed25519.PublicKey, payload any, signature []byte) error {
	if len(pub) != ed25519.PublicKeySize {
		return ErrInvalidEd25519Key
	}
	if len(signature) != ed25519.SignatureSize {
		return ErrInvalidSignature
	}
	canonical, err := CanonicalizeJSON(payload)
	if err != nil {
		return err
	}
	if !ed25519.Verify(pub, canonical, signature) {
		return ErrInvalidSignature
	}
	return nil
}

type canonicalRemediationPayload struct {
	Schema        string                    `json:"schema"`
	TaskID        string                    `json:"task_id"`
	TargetAgentID string                    `json:"target_agent_id"`
	Nonce         string                    `json:"nonce"`
	Action        protocol.ActionType       `json:"action"`
	Parameters    protocol.ActionParameters `json:"parameters"`
	IssuedAt      string                    `json:"issued_at"`
	ExpiresAt     string                    `json:"expires_at"`
}

func buildCanonicalRemediationPayload(task *protocol.SignedRemediationTask) canonicalRemediationPayload {
	return canonicalRemediationPayload{
		Schema:        RemediationSigningSchema,
		TaskID:        task.TaskID,
		TargetAgentID: task.TargetAgentID,
		Nonce:         task.Nonce,
		Action:        task.Action,
		Parameters:    task.Parameters,
		IssuedAt:      task.IssuedAt.UTC().Format(time.RFC3339Nano),
		ExpiresAt:     task.ExpiresAt.UTC().Format(time.RFC3339Nano),
	}
}

// SignRemediationTask validates an unsigned task (auto-populating a random cryptographic
// Nonce if unset), normalizes timestamps to UTC, signs its canonical JSON representation
// with the offline administrator Ed25519 private key, and writes the base64 signature onto task.Signature.
func SignRemediationTask(priv ed25519.PrivateKey, task *protocol.SignedRemediationTask) error {
	if len(priv) != ed25519.PrivateKeySize {
		return ErrInvalidEd25519Key
	}
	if task == nil {
		return protocol.ErrInvalidIdentifier
	}
	if task.Nonce == "" {
		nonce, err := GenerateNonce()
		if err != nil {
			return err
		}
		task.Nonce = nonce
	}
	task.IssuedAt = task.IssuedAt.UTC()
	task.ExpiresAt = task.ExpiresAt.UTC()

	if err := task.ValidateUnsigned(); err != nil {
		return err
	}

	sig, err := SignCanonicalJSON(priv, buildCanonicalRemediationPayload(task))
	if err != nil {
		return err
	}
	task.Signature = base64.StdEncoding.EncodeToString(sig)
	return nil
}

// VerifierOption customizes a RemediationVerifier instance.
type VerifierOption func(*RemediationVerifier)

// WithAgentID binds the verifier to a specific starfort agent identity, rejecting
// tasks signed for any other agent.
func WithAgentID(agentID string) VerifierOption {
	return func(v *RemediationVerifier) {
		v.agentID = agentID
	}
}

// WithClock overrides the clock source used for timestamp skew, expiry, and replay-cache eviction.
func WithClock(nowFn func() time.Time) VerifierOption {
	return func(v *RemediationVerifier) {
		if nowFn != nil {
			v.nowFn = nowFn
		}
	}
}

// WithMaxClockSkew configures tolerance for tasks whose IssuedAt is slightly ahead of local time.
func WithMaxClockSkew(skew time.Duration) VerifierOption {
	return func(v *RemediationVerifier) {
		if skew >= 0 {
			v.maxClockSkew = skew
		}
	}
}

// WithMaxTaskTTL configures the maximum permitted lifetime (ExpiresAt - IssuedAt) of a signed task.
func WithMaxTaskTTL(ttl time.Duration) VerifierOption {
	return func(v *RemediationVerifier) {
		if ttl > 0 {
			v.maxTaskTTL = ttl
		}
	}
}

// RemediationVerifier performs stateful verification of SignedRemediationTask payloads on
// starfort agents: validating strict parameter regexes, target binding, timestamp freshness,
// Ed25519 signature authenticity, and nonce/task_id replay protection.
type RemediationVerifier struct {
	adminPubKey  ed25519.PublicKey
	agentID      string
	maxClockSkew time.Duration
	maxTaskTTL   time.Duration
	nowFn        func() time.Time

	mu         sync.Mutex
	seenNonces map[string]time.Time
	seenTasks  map[string]time.Time
}

// NewRemediationVerifier constructs a verifier pinned to the offline admin Ed25519 public key.
func NewRemediationVerifier(adminPubKey ed25519.PublicKey, opts ...VerifierOption) (*RemediationVerifier, error) {
	if len(adminPubKey) != ed25519.PublicKeySize {
		return nil, ErrInvalidEd25519Key
	}
	v := &RemediationVerifier{
		adminPubKey:  slices.Clone(adminPubKey),
		maxClockSkew: DefaultMaxClockSkew,
		maxTaskTTL:   DefaultMaxTaskTTL,
		nowFn:        time.Now,
		seenNonces:   make(map[string]time.Time),
		seenTasks:    make(map[string]time.Time),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(v)
		}
	}
	return v, nil
}

// Verify checks structural & regex invariants, target agent binding, timestamp bounds,
// Ed25519 canonical JSON signature validity, and single-use replay protection.
func (v *RemediationVerifier) Verify(task *protocol.SignedRemediationTask) error {
	if v == nil || len(v.adminPubKey) != ed25519.PublicKeySize {
		return ErrInvalidEd25519Key
	}
	if err := task.Validate(); err != nil {
		return err
	}
	if v.agentID != "" && task.TargetAgentID != v.agentID {
		return fmt.Errorf("%w: expected %q, got %q", ErrAgentIDMismatch, v.agentID, task.TargetAgentID)
	}

	now := v.nowFn().UTC()
	issued := task.IssuedAt.UTC()
	expires := task.ExpiresAt.UTC()

	if issued.After(now.Add(v.maxClockSkew)) {
		return fmt.Errorf("%w: issued_at=%s, now=%s", ErrTaskIssuedInFuture, issued.Format(time.RFC3339), now.Format(time.RFC3339))
	}
	if !now.Before(expires) {
		return fmt.Errorf("%w: expires_at=%s, now=%s", ErrTaskExpired, expires.Format(time.RFC3339), now.Format(time.RFC3339))
	}
	if expires.Sub(issued) > v.maxTaskTTL {
		return fmt.Errorf("%w: ttl=%s > max=%s", ErrTaskTTLExceeded, expires.Sub(issued), v.maxTaskTTL)
	}

	sigBytes, err := base64.StdEncoding.DecodeString(task.Signature)
	if err != nil {
		return fmt.Errorf("%w: %v", protocol.ErrInvalidSignatureFormat, err)
	}
	if err := VerifyCanonicalJSON(v.adminPubKey, buildCanonicalRemediationPayload(task), sigBytes); err != nil {
		return err
	}

	// Only record nonces/task IDs after cryptographic signature verification passes,
	// preventing unauthenticated callers from polluting the replay cache.
	v.mu.Lock()
	defer v.mu.Unlock()

	v.evictExpiredLocked(now)

	if _, exists := v.seenNonces[task.Nonce]; exists {
		return fmt.Errorf("%w: nonce %q already used", ErrTaskReplayed, task.Nonce)
	}
	if _, exists := v.seenTasks[task.TaskID]; exists {
		return fmt.Errorf("%w: task_id %q already executed", ErrTaskReplayed, task.TaskID)
	}

	v.seenNonces[task.Nonce] = expires
	v.seenTasks[task.TaskID] = expires
	return nil
}

func (v *RemediationVerifier) evictExpiredLocked(now time.Time) {
	for nonce, exp := range v.seenNonces {
		if !now.Before(exp) {
			delete(v.seenNonces, nonce)
		}
	}
	for taskID, exp := range v.seenTasks {
		if !now.Before(exp) {
			delete(v.seenTasks, taskID)
		}
	}
}
