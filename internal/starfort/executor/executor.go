// Package executor implements starfort's cryptographically verified, allowlisted
// defensive remediation task executor. It enforces read-only mode by default,
// offline Ed25519 signature verification, target binding, expiration & replay
// protection, local allowlist checks, and shell-free absolute-path command execution.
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
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/tekdwn/Vauban/internal/starfort/config"
	"github.com/tekdwn/Vauban/pkg/crypto"
	"github.com/tekdwn/Vauban/pkg/protocol"
)

// DefaultPackageUpdateTimeout provides an extended execution window for package
// managers so apt-get/dnf are not killed mid-transaction leaving dpkg unconfigured.
const DefaultPackageUpdateTimeout = 5 * time.Minute

// Sentinel errors returned by Executor.
var (
	ErrReadOnlyMode           = errors.New("starfort/executor: remediation rejected in --read-only mode")
	ErrNonceStatePathRequired = errors.New("starfort/executor: nonce_state_path is mandatory when --read-only=false")
	ErrNotAllowlisted         = errors.New("starfort/executor: target resource is not permitted by local allowlist")
	ErrForbiddenBinary        = errors.New("starfort/executor: shell interpreter invocation is forbidden")
	ErrUnsafeArgument         = errors.New("starfort/executor: unsafe or malformed command argument")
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

// trustedRemediationBinaries maps each compiled remediation tool to verified absolute
// system paths so execution never relies on the parent process's untrusted PATH.
var trustedRemediationBinaries = map[string][]string{
	"/usr/bin/systemctl":  {"/usr/bin/systemctl", "/bin/systemctl"},
	"/usr/bin/apt-get":    {"/usr/bin/apt-get"},
	"/usr/bin/dnf":        {"/usr/bin/dnf"},
	"/usr/sbin/ufw":       {"/usr/sbin/ufw", "/sbin/ufw"},
	"/usr/sbin/iptables":  {"/usr/sbin/iptables", "/sbin/iptables"},
	"/usr/sbin/ip6tables": {"/usr/sbin/ip6tables", "/sbin/ip6tables"},
}

// CommandRunner executes an allowlisted binary via its absolute path with explicit arguments.
type CommandRunner interface {
	Run(ctx context.Context, binary string, args ...string) ([]byte, error)
}

// ExecRunner executes binaries directly via os/exec.CommandContext using verified
// absolute system paths (never searching PATH and never invoking a shell).
type ExecRunner struct{}

// Run resolves binary against trustedRemediationBinaries, verifies it is not group/world-writable,
// and executes it via exec.CommandContext.
func (ExecRunner) Run(ctx context.Context, binary string, args ...string) ([]byte, error) {
	if err := ValidateArgv(binary, args...); err != nil {
		return nil, err
	}
	candidates, ok := trustedRemediationBinaries[binary]
	if !ok {
		return nil, fmt.Errorf("%w: %q is not in compiled trusted binary table", ErrUnsafeArgument, binary)
	}
	var resolved string
	for _, absPath := range candidates {
		info, err := os.Stat(absPath)
		if err == nil && info.Mode().IsRegular() && (runtime.GOOS == "windows" || (info.Mode().Perm()&0o022) == 0) {
			resolved = absPath
			break
		}
	}
	if resolved == "" {
		return nil, fmt.Errorf("starfort/executor: trusted binary %q not found on host", binary)
	}
	cmd := exec.CommandContext(ctx, resolved, args...)
	cmd.Env = []string{
		"LC_ALL=C",
		"DEBIAN_FRONTEND=noninteractive",
		"PATH=/usr/sbin:/usr/bin:/sbin:/bin",
	}
	return cmd.CombinedOutput()
}

// ValidateArgv ensures binary is an explicit absolute path, is not a shell interpreter,
// and that neither binary nor any argument contains control characters or shell metacharacters.
func ValidateArgv(binary string, args ...string) error {
	trimmed := strings.TrimSpace(binary)
	base := strings.ToLower(filepath.Base(trimmed))
	if base == "" || base == "." {
		return fmt.Errorf("%w: empty binary", ErrUnsafeArgument)
	}
	if _, forbidden := forbiddenShellBinaries[base]; forbidden {
		return fmt.Errorf("%w: %q", ErrForbiddenBinary, binary)
	}
	if !strings.HasPrefix(trimmed, "/") {
		return fmt.Errorf("%w: binary %q must be an absolute path", ErrUnsafeArgument, binary)
	}
	if protocol.ContainsShellMetacharacters(trimmed) {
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

// WithNonceStateFile configures on-disk persistence of executed nonces and task IDs
// so replay mitigation survives starfort daemon restarts.
func WithNonceStateFile(path string) Option {
	return func(e *Executor) {
		e.nonceStatePath = strings.TrimSpace(path)
	}
}

// WithCommandTimeout sets the default execution duration for service/firewall remediation actions.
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
	pkgTimeout     time.Duration
	nonceStatePath string
	kubeCfg        KubeConfig

	mu            sync.Mutex
	persistedSeen persistedNonceState
}

// New constructs a task Executor bound to agentID and adminPub.
func New(
	agentID string,
	adminPub ed25519.PublicKey,
	readOnly bool,
	allowlist config.RemediationAllowlist,
	opts ...Option,
) (*Executor, error) {
	if !protocol.IsValidIdentifier(agentID) {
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
		pkgTimeout: DefaultPackageUpdateTimeout,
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

// Execute runs ExecuteTask and packages the outcome as a protocol.RemediationTaskResult.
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
	if e.readOnly {
		return "", ErrReadOnlyMode
	}

	if err := e.verifier.Verify(&task); err != nil {
		return "", err
	}

	if err := e.recordPersistentNonce(task.Nonce, task.TaskID, task.ExpiresAt.UTC()); err != nil {
		return "", err
	}

	if isK8sAction(task.Action) {
		runCtx, cancel := context.WithTimeout(ctx, e.cmdTimeout)
		defer cancel()
		return e.executeK8sTask(runCtx, task)
	}

	binary, args, summary, err := e.buildAllowlistedCommand(task)
	if err != nil {
		return "", err
	}
	if err := ValidateArgv(binary, args...); err != nil {
		return "", err
	}

	timeout := e.cmdTimeout
	if task.Action == protocol.ActionUpdatePackage && e.pkgTimeout > timeout {
		timeout = e.pkgTimeout
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	if out, err := e.runner.Run(runCtx, binary, args...); err != nil {
		if msg := sanitizeCommandOutput(out); msg != "" {
			return "", fmt.Errorf("starfort/executor: %s failed: %w (%s)", summary, err, msg)
		}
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
		return "/usr/bin/systemctl",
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
		if strings.HasPrefix(params.PackageName, "-") || strings.HasPrefix(params.TargetVersion, "-") ||
			strings.HasSuffix(params.PackageName, "+") || strings.HasSuffix(params.PackageName, "-") ||
			strings.HasSuffix(params.TargetVersion, "+") || strings.HasSuffix(params.TargetVersion, "-") {
			return "", nil, "", fmt.Errorf("%w: package modifier prefix/suffix rejected", ErrUnsafeArgument)
		}
		if !slices.Contains(e.allowlist.AllowedPackages, params.PackageName) {
			return "", nil, "", fmt.Errorf("%w: package %q not in allowed_packages", ErrNotAllowlisted, params.PackageName)
		}
		switch e.allowlist.PackageManager {
		case "dnf":
			// TargetVersion is guaranteed by protocol.UpdatePackageParams.Validate() to start
			// with a digit 0-9, eliminating subpackage name ambiguity in <name>-<version>.
			spec := params.PackageName + "-" + params.TargetVersion
			return "/usr/bin/dnf",
				[]string{"upgrade", "-y", "--setopt=install_weak_deps=False", "--", spec},
				fmt.Sprintf("updated package %s to %s via dnf", params.PackageName, params.TargetVersion),
				nil
		default: // "apt"
			spec := params.PackageName + "=" + params.TargetVersion
			return "/usr/bin/apt-get",
				[]string{
					"install",
					"-y",
					"--only-upgrade",
					"-o", "Dpkg::Options::=--force-confdef",
					"-o", "Dpkg::Options::=--force-confold",
					"--",
					spec,
				},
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
			bin := "/usr/sbin/iptables"
			if prefix.Addr().Is6() {
				bin = "/usr/sbin/ip6tables"
			}
			chain := "INPUT"
			if params.Direction == protocol.FirewallDirectionOutbound {
				chain = "OUTPUT"
			}
			if params.Decision == protocol.FirewallDecisionDeny {
				// Insert DROP rules at position 1 so they evaluate ahead of existing ACCEPT rules.
				return bin,
					[]string{"-I", chain, "1", "-p", string(params.Protocol), "-s", prefix.String(), "--dport", portStr, "-j", "DROP"},
					fmt.Sprintf("inserted %s DROP rule at top of %s on %s/%s from %s", filepath.Base(bin), chain, portStr, params.Protocol, prefix.String()),
					nil
			}
			return bin,
				[]string{"-A", chain, "-p", string(params.Protocol), "-s", prefix.String(), "--dport", portStr, "-j", "ACCEPT"},
				fmt.Sprintf("appended %s ACCEPT rule to %s on %s/%s from %s", filepath.Base(bin), chain, portStr, params.Protocol, prefix.String()),
				nil
		default: // "ufw"
			dirArg := "in"
			if params.Direction == protocol.FirewallDirectionOutbound {
				dirArg = "out"
			}
			if params.Decision == protocol.FirewallDecisionDeny {
				return "/usr/sbin/ufw",
					[]string{"insert", "1", "deny", dirArg, "proto", string(params.Protocol), "from", prefix.String(), "to", "any", "port", portStr},
					fmt.Sprintf("inserted ufw deny %s rule on %s/%s from %s", dirArg, portStr, params.Protocol, prefix.String()),
					nil
			}
			return "/usr/sbin/ufw",
				[]string{"allow", dirArg, "proto", string(params.Protocol), "from", prefix.String(), "to", "any", "port", portStr},
				fmt.Sprintf("applied ufw allow %s rule on %s/%s from %s", dirArg, portStr, params.Protocol, prefix.String()),
				nil
		}

	case protocol.ActionRevokeFirewallRule:
		params := task.Parameters.RevokeFirewallRule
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
			bin := "/usr/sbin/iptables"
			if prefix.Addr().Is6() {
				bin = "/usr/sbin/ip6tables"
			}
			chain := "INPUT"
			if params.Direction == protocol.FirewallDirectionOutbound {
				chain = "OUTPUT"
			}
			verdict := "ACCEPT"
			if params.Decision == protocol.FirewallDecisionDeny {
				verdict = "DROP"
			}
			return bin,
				[]string{"-D", chain, "-p", string(params.Protocol), "-s", prefix.String(), "--dport", portStr, "-j", verdict},
				fmt.Sprintf("revoked %s %s rule from %s on %s/%s from %s", filepath.Base(bin), verdict, chain, portStr, params.Protocol, prefix.String()),
				nil
		default: // "ufw"
			dirArg := "in"
			if params.Direction == protocol.FirewallDirectionOutbound {
				dirArg = "out"
			}
			decArg := "allow"
			if params.Decision == protocol.FirewallDecisionDeny {
				decArg = "deny"
			}
			return "/usr/sbin/ufw",
				[]string{"delete", decArg, dirArg, "proto", string(params.Protocol), "from", prefix.String(), "to", "any", "port", portStr},
				fmt.Sprintf("revoked ufw %s %s rule on %s/%s from %s", decArg, dirArg, portStr, params.Protocol, prefix.String()),
				nil
		}

	case protocol.ActionManageService:
		params := task.Parameters.ManageService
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
		var verb string
		switch params.Operation {
		case protocol.ServiceOpReload:
			verb = "reloaded"
		case protocol.ServiceOpRestart:
			verb = "restarted"
		case protocol.ServiceOpStop:
			verb = "stopped"
		default:
			return "", nil, "", fmt.Errorf("%w: invalid service operation %q", protocol.ErrInvalidActionParams, params.Operation)
		}
		return "/usr/bin/systemctl",
			[]string{string(params.Operation), params.UnitName},
			fmt.Sprintf("%s service %s", verb, params.UnitName),
			nil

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

func sanitizeCommandOutput(out []byte) string {
	if len(out) == 0 {
		return ""
	}
	var b strings.Builder
	prevSpace := false
	for _, r := range strings.TrimSpace(string(out)) {
		switch {
		case r == '\n' || r == '\r' || r == '\t' || r == ' ':
			if !prevSpace {
				b.WriteByte(' ')
				prevSpace = true
			}
		case r >= 0x20 && r != 0x7f:
			b.WriteRune(r)
			prevSpace = false
		}
		if b.Len() >= 256 {
			break
		}
	}
	return strings.TrimSpace(b.String())
}

func truncateDetail(s string) string {
	const maxLen = 1024
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen]
}
