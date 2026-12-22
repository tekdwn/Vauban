// Package executor implements starfort's cryptographically verified, allowlisted
// defensive remediation task executor. It enforces read-only mode by default,
// offline Ed25519 signature verification, target binding, expiration & replay
// protection, local allowlist checks, and shell-free exec.CommandContext execution.
package executor

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/tekdwn/Vauban/internal/starfort/config"
	"github.com/tekdwn/Vauban/pkg/crypto"
	"github.com/tekdwn/Vauban/pkg/protocol"
)

// Sentinel errors returned by Executor.
var (
	ErrReadOnlyMode    = errors.New("starfort/executor: remediation rejected in --read-only mode")
	ErrNotAllowlisted  = errors.New("starfort/executor: target resource is not permitted by local allowlist")
	ErrForbiddenBinary = errors.New("starfort/executor: shell interpreter invocation is forbidden")
	ErrUnsafeArgument  = errors.New("starfort/executor: unsafe or malformed command argument")
)

var forbiddenShellBinaries = map[string]struct{}{
	"sh":         {},
	"bash":       {},
	"dash":       {},
	"zsh":        {},
	"ksh":        {},
	"csh":        {},
	"cmd":        {},
	"cmd.exe":    {},
	"powershell": {},
	"pwsh":       {},
}

// CommandRunner executes an allowlisted binary with explicit arguments (never a shell).
type CommandRunner interface {
	Run(ctx context.Context, binary string, args ...string) ([]byte, error)
}

// ExecRunner executes binaries directly via os/exec.CommandContext with sanitized environment
// and an explicit block against shell interpreters.
type ExecRunner struct{}

// Run executes binary with args via exec.CommandContext without shell interpolation.
func (ExecRunner) Run(ctx context.Context, binary string, args ...string) ([]byte, error) {
	if err := ValidateArgv(binary, args...); err != nil {
		return nil, err
	}
	cmd := exec.CommandContext(ctx, binary, args...)
	cmd.Env = []string{"LC_ALL=C", "PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
	return cmd.CombinedOutput()
}

// ValidateArgv ensures binary is not a shell interpreter and that neither binary nor any
// argument contains NUL/newline/control characters or shell metacharacters.
func ValidateArgv(binary string, args ...string) error {
	base := strings.ToLower(filepath.Base(strings.TrimSpace(binary)))
	if base == "" || base == "." {
		return fmt.Errorf("%w: empty binary", ErrUnsafeArgument)
	}
	if _, forbidden := forbiddenShellBinaries[base]; forbidden {
		return fmt.Errorf("%w: %q", ErrForbiddenBinary, binary)
	}
	if protocol.ContainsShellMetacharacters(binary) {
		return fmt.Errorf("%w: metacharacter in binary %q", ErrUnsafeArgument, binary)
	}
	for i, arg := range args {
		if protocol.ContainsShellMetacharacters(arg) {
			return fmt.Errorf("%w: metacharacter in arg[%d]=%q", ErrUnsafeArgument, i, arg)
		}
	}
	return nil
}

// Option customizes an Executor instance.
type Option func(*Executor)

// WithRunner overrides the underlying CommandRunner (used for unit tests).
func WithRunner(r CommandRunner) Option {
	return func(e *Executor) {
		if r != nil {
			e.runner = r
		}
	}
}

// WithClock overrides the clock used for task expiry, skew, and receipts.
func WithClock(nowFn func() time.Time) Option {
	return func(e *Executor) {
		if nowFn != nil {
			e.nowFn = nowFn
		}
	}
}

// WithNonceStateFile enables on-disk persistence of executed nonces and task IDs
// so replay mitigation survives starfort daemon restarts.
func WithNonceStateFile(path string) Option {
	return func(e *Executor) {
		e.nonceStatePath = strings.TrimSpace(path)
	}
}

// WithCommandTimeout sets the maximum execution duration per remediation action.
func WithCommandTimeout(d time.Duration) Option {
	return func(e *Executor) {
		if d > 0 {
			e.cmdTimeout = d
		}
	}
}

type persistedNonceState struct {
	Nonces map[string]time.Time `json:"nonces"`
	Tasks  map[string]time.Time `json:"tasks"`
}

// Executor verifies offline Ed25519 signatures, local allowlists, and read-only mode
// before dispatching compiled ActionType handlers without shell interpolation.
type Executor struct {
	agentID        string
	readOnly       bool
	allowlist      config.RemediationAllowlist
	verifier       *crypto.RemediationVerifier
	runner         CommandRunner
	nowFn          func() time.Time
	cmdTimeout     time.Duration
	nonceStatePath string

	mu            sync.Mutex
	persistedSeen persistedNonceState
}

// New constructs a task Executor bound to agentID and adminPub.
// Note: readOnly is an explicit required parameter (defaulting to true at the CLI layer)
// so callers must consciously opt in to remediation execution.
func New(
	agentID string,
	adminPub ed25519.PublicKey,
	readOnly bool,
	allowlist config.RemediationAllowlist,
	opts ...Option,
) (*Executor, error) {
	if strings.TrimSpace(agentID) == "" || protocol.ContainsShellMetacharacters(agentID) {
		return nil, fmt.Errorf("%w: agent_id=%q", protocol.ErrInvalidIdentifier, agentID)
	}
	if allowlist.PackageManager == "" {
		allowlist.PackageManager = config.DefaultPackageManager
	}
	if allowlist.FirewallBackend == "" {
		allowlist.FirewallBackend = config.DefaultFirewallBackend
	}

	e := &Executor{
		agentID:    agentID,
		readOnly:   readOnly,
		allowlist:  allowlist,
		runner:     ExecRunner{},
		nowFn:      time.Now,
		cmdTimeout: config.DefaultCommandTimeout,
		persistedSeen: persistedNonceState{
			Nonces: make(map[string]time.Time),
			Tasks:  make(map[string]time.Time),
		},
	}
	for _, opt := range opts {
		if opt != nil {
			opt(e)
		}
	}

	verifier, err := crypto.NewRemediationVerifier(
		adminPub,
		crypto.WithAgentID(agentID),
		crypto.WithClock(e.nowFn),
	)
	if err != nil {
		return nil, err
	}
	e.verifier = verifier

	if e.nonceStatePath != "" {
		if err := e.loadNonceState(); err != nil {
			return nil, err
		}
	}
	return e, nil
}

// ReadOnly reports whether this Executor is running in --read-only mode.
func (e *Executor) ReadOnly() bool {
	return e.readOnly
}

// Execute runs ExecuteTask and packages the outcome as a protocol.RemediationTaskResult
// suitable for reporting back to vauban-server.
func (e *Executor) Execute(ctx context.Context, task protocol.SignedRemediationTask) protocol.RemediationTaskResult {
	detail, err := e.ExecuteTask(ctx, task)
	now := e.nowFn().UTC()
	if err != nil {
		return protocol.RemediationTaskResult{
			TaskID:      task.TaskID,
			AgentID:     e.agentID,
			Status:      protocol.TaskStatusFailed,
			Detail:      truncateDetail(err.Error()),
			CompletedAt: now,
		}
	}
	return protocol.RemediationTaskResult{
		TaskID:      task.TaskID,
		AgentID:     e.agentID,
		Status:      protocol.TaskStatusSucceeded,
		Detail:      truncateDetail(detail),
		CompletedAt: now,
	}
}

// ExecuteTask enforces read-only mode, Ed25519 signature + target + expiry + replay checks,
// local allowlist validation, and parameterized shell-free command execution.
func (e *Executor) ExecuteTask(ctx context.Context, task protocol.SignedRemediationTask) (string, error) {
	// 1. Read-only mode gate (enabled by default on starfort daemon).
	if e.readOnly {
		return "", ErrReadOnlyMode
	}

	// 2. Cryptographic Ed25519 signature, strict parameter regex, target_agent_id,
	//    timestamp expiry/skew, and in-memory replay verification.
	if err := e.verifier.Verify(&task); err != nil {
		return "", err
	}

	// 3. Persistent replay state check (if NonceStatePath is configured).
	if err := e.recordPersistentNonce(task.Nonce, task.TaskID, task.ExpiresAt.UTC()); err != nil {
		return "", err
	}

	// 4. Local allowlist & fixed-argv command construction (zero shell interpolation).
	binary, args, summary, err := e.buildAllowlistedCommand(task)
	if err != nil {
		return "", err
	}
	if err := ValidateArgv(binary, args...); err != nil {
		return "", err
	}

	runCtx, cancel := context.WithTimeout(ctx, e.cmdTimeout)
	defer cancel()

	if _, err := e.runner.Run(runCtx, binary, args...); err != nil {
		return "", fmt.Errorf("starfort/executor: %s failed: %w", summary, err)
	}
	return summary, nil
}

func (e *Executor) buildAllowlistedCommand(task protocol.SignedRemediationTask) (string, []string, string, error) {
	switch task.Action {
	case protocol.ActionReloadService:
		params := task.Parameters.ReloadService
		if params == nil {
			return "", nil, "", protocol.ErrInvalidActionParams
		}
		if err := params.Validate(); err != nil {
			return "", nil, "", err
		}
		if strings.HasPrefix(params.UnitName, "-") {
			return "", nil, "", fmt.Errorf("%w: leading hyphen in unit_name", ErrUnsafeArgument)
		}
		if !slices.Contains(e.allowlist.AllowedServices, params.UnitName) {
			return "", nil, "", fmt.Errorf("%w: service %q not in allowed_services", ErrNotAllowlisted, params.UnitName)
		}
		return "systemctl",
			[]string{"reload", "--", params.UnitName},
			fmt.Sprintf("reloaded service %s", params.UnitName),
			nil

	case protocol.ActionUpdatePackage:
		params := task.Parameters.UpdatePackage
		if params == nil {
			return "", nil, "", protocol.ErrInvalidActionParams
		}
		if err := params.Validate(); err != nil {
			return "", nil, "", err
		}
		if strings.HasPrefix(params.PackageName, "-") || strings.HasPrefix(params.TargetVersion, "-") {
			return "", nil, "", fmt.Errorf("%w: leading hyphen in package parameters", ErrUnsafeArgument)
		}
		if !slices.Contains(e.allowlist.AllowedPackages, params.PackageName) {
			return "", nil, "", fmt.Errorf("%w: package %q not in allowed_packages", ErrNotAllowlisted, params.PackageName)
		}
		switch e.allowlist.PackageManager {
		case "dnf":
			spec := params.PackageName + "-" + params.TargetVersion
			return "dnf",
				[]string{"upgrade", "-y", "--", spec},
				fmt.Sprintf("updated package %s to %s via dnf", params.PackageName, params.TargetVersion),
				nil
		default: // "apt"
			spec := params.PackageName + "=" + params.TargetVersion
			return "apt-get",
				[]string{"install", "-y", "--only-upgrade", "--", spec},
				fmt.Sprintf("updated package %s to %s via apt-get", params.PackageName, params.TargetVersion),
				nil
		}

	case protocol.ActionApplyFirewallRule:
		params := task.Parameters.ApplyFirewallRule
		if params == nil {
			return "", nil, "", protocol.ErrInvalidActionParams
		}
		if err := params.Validate(); err != nil {
			return "", nil, "", err
		}
		if !slices.Contains(e.allowlist.AllowedFirewallPorts, params.Port) {
			return "", nil, "", fmt.Errorf("%w: port %d not in allowed_firewall_ports", ErrNotAllowlisted, params.Port)
		}
		prefix, err := netip.ParsePrefix(params.SourceCIDR)
		if err != nil || !prefix.IsValid() || prefix.Masked() != prefix {
			return "", nil, "", protocol.ErrInvalidCIDR
		}
		portStr := strconv.FormatUint(uint64(params.Port), 10)

		switch e.allowlist.FirewallBackend {
		case "iptables":
			bin := "iptables"
			if prefix.Addr().Is6() {
				bin = "ip6tables"
			}
			chain := "INPUT"
			if params.Direction == protocol.FirewallDirectionOutbound {
				chain = "OUTPUT"
			}
			jump := "DROP"
			if params.Decision == protocol.FirewallDecisionAllow {
				jump = "ACCEPT"
			}
			return bin,
				[]string{"-A", chain, "-p", string(params.Protocol), "-s", prefix.String(), "--dport", portStr, "-j", jump},
				fmt.Sprintf("applied %s %s rule on %s/%s from %s", bin, jump, portStr, params.Protocol, prefix.String()),
				nil
		default: // "ufw"
			dirArg := "in"
			if params.Direction == protocol.FirewallDirectionOutbound {
				dirArg = "out"
			}
			return "ufw",
				[]string{string(params.Decision), dirArg, "proto", string(params.Protocol), "from", prefix.String(), "to", "any", "port", portStr},
				fmt.Sprintf("applied ufw %s %s rule on %s/%s from %s", params.Decision, dirArg, portStr, params.Protocol, prefix.String()),
				nil
		}

	default:
		return "", nil, "", fmt.Errorf("%w: %q", protocol.ErrInvalidActionType, task.Action)
	}
}

func (e *Executor) loadNonceState() error {
	raw, err := os.ReadFile(e.nonceStatePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("starfort/executor: read nonce state %q: %w", e.nonceStatePath, err)
	}
	var state persistedNonceState
	if err := json.Unmarshal(raw, &state); err != nil {
		return fmt.Errorf("starfort/executor: parse nonce state %q: %w", e.nonceStatePath, err)
	}
	if state.Nonces == nil {
		state.Nonces = make(map[string]time.Time)
	}
	if state.Tasks == nil {
		state.Tasks = make(map[string]time.Time)
	}
	e.persistedSeen = state
	return nil
}

func (e *Executor) recordPersistentNonce(nonce, taskID string, expiresAt time.Time) error {
	if e.nonceStatePath == "" {
		return nil
	}
	e.mu.Lock()
	defer e.mu.Unlock()

	now := e.nowFn().UTC()
	for k, exp := range e.persistedSeen.Nonces {
		if !now.Before(exp) {
			delete(e.persistedSeen.Nonces, k)
		}
	}
	for k, exp := range e.persistedSeen.Tasks {
		if !now.Before(exp) {
			delete(e.persistedSeen.Tasks, k)
		}
	}

	if _, dup := e.persistedSeen.Nonces[nonce]; dup {
		return fmt.Errorf("%w: persisted nonce %q already used", crypto.ErrTaskReplayed, nonce)
	}
	if _, dup := e.persistedSeen.Tasks[taskID]; dup {
		return fmt.Errorf("%w: persisted task_id %q already executed", crypto.ErrTaskReplayed, taskID)
	}

	e.persistedSeen.Nonces[nonce] = expiresAt
	e.persistedSeen.Tasks[taskID] = expiresAt

	raw, err := json.Marshal(e.persistedSeen)
	if err != nil {
		return fmt.Errorf("starfort/executor: marshal nonce state: %w", err)
	}
	if dir := filepath.Dir(e.nonceStatePath); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("starfort/executor: create nonce state dir: %w", err)
		}
	}
	tmpPath := e.nonceStatePath + ".tmp"
	if err := os.WriteFile(tmpPath, raw, 0o600); err != nil {
		return fmt.Errorf("starfort/executor: write nonce state: %w", err)
	}
	if err := os.Rename(tmpPath, e.nonceStatePath); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("starfort/executor: commit nonce state: %w", err)
	}
	return nil
}

func truncateDetail(s string) string {
	const maxLen = 1024
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen]
}
