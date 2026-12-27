package protocol

import (
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"net/netip"
	"time"
)

// ActionType is the closed compiled enumeration of privileged defensive actions
// that starfort can execute after offline Ed25519 signature verification.
type ActionType string

const (
	ActionReloadService      ActionType = "ACTION_RELOAD_SERVICE"
	ActionUpdatePackage      ActionType = "ACTION_UPDATE_PACKAGE"
	ActionApplyFirewallRule  ActionType = "ACTION_APPLY_FIREWALL_RULE"
	ActionRevokeFirewallRule ActionType = "ACTION_REVOKE_FIREWALL_RULE"
	ActionManageService      ActionType = "ACTION_MANAGE_SERVICE"
)

// IsValid reports whether a belongs to the compiled allowlist of starfort actions.
func (a ActionType) IsValid() bool {
	switch a {
	case ActionReloadService, ActionUpdatePackage, ActionApplyFirewallRule, ActionRevokeFirewallRule, ActionManageService:
		return true
	default:
		return false
	}
}

// ServiceOperation enumerates allowed lifecycle operations for ACTION_MANAGE_SERVICE.
type ServiceOperation string

const (
	ServiceOpReload  ServiceOperation = "reload"
	ServiceOpRestart ServiceOperation = "restart"
	ServiceOpStop    ServiceOperation = "stop"
)

// IsValid reports whether o is a supported ServiceOperation.
func (o ServiceOperation) IsValid() bool {
	switch o {
	case ServiceOpReload, ServiceOpRestart, ServiceOpStop:
		return true
	default:
		return false
	}
}

// FirewallDirection enumerates traffic direction for host firewall rules.
type FirewallDirection string

const (
	FirewallDirectionInbound  FirewallDirection = "inbound"
	FirewallDirectionOutbound FirewallDirection = "outbound"
)

// IsValid reports whether d is a supported FirewallDirection.
func (d FirewallDirection) IsValid() bool {
	return d == FirewallDirectionInbound || d == FirewallDirectionOutbound
}

// FirewallDecision enumerates allow/deny verdicts for host firewall rules.
type FirewallDecision string

const (
	FirewallDecisionAllow FirewallDecision = "allow"
	FirewallDecisionDeny  FirewallDecision = "deny"
)

// IsValid reports whether d is a supported FirewallDecision.
func (d FirewallDecision) IsValid() bool {
	return d == FirewallDecisionAllow || d == FirewallDecisionDeny
}

// ReloadServiceParams holds strictly validated parameters for ACTION_RELOAD_SERVICE.
type ReloadServiceParams struct {
	UnitName string `json:"unit_name"`
}

// Validate enforces strict systemd unit naming without shell metacharacters.
func (p *ReloadServiceParams) Validate() error {
	if p == nil {
		return fmt.Errorf("%w: reload_service parameters required", ErrInvalidActionParams)
	}
	if ContainsShellMetacharacters(p.UnitName) {
		return fmt.Errorf("%w in reload_service.unit_name", ErrShellMetacharDetected)
	}
	if !reSystemdUnit.MatchString(p.UnitName) {
		return fmt.Errorf("%w: invalid unit_name %q", ErrInvalidActionParams, p.UnitName)
	}
	return nil
}

// UpdatePackageParams holds strictly validated parameters for ACTION_UPDATE_PACKAGE.
type UpdatePackageParams struct {
	PackageName   string `json:"package_name"`
	TargetVersion string `json:"target_version"`
}

// Validate enforces strict package name and version regexes without leading flags or shell metacharacters.
func (p *UpdatePackageParams) Validate() error {
	if p == nil {
		return fmt.Errorf("%w: update_package parameters required", ErrInvalidActionParams)
	}
	if ContainsShellMetacharacters(p.PackageName) {
		return fmt.Errorf("%w in update_package.package_name", ErrShellMetacharDetected)
	}
	if ContainsShellMetacharacters(p.TargetVersion) {
		return fmt.Errorf("%w in update_package.target_version", ErrShellMetacharDetected)
	}
	if !rePackageName.MatchString(p.PackageName) {
		return fmt.Errorf("%w: invalid package_name %q", ErrInvalidActionParams, p.PackageName)
	}
	if !rePackageVersion.MatchString(p.TargetVersion) {
		return fmt.Errorf("%w: invalid target_version %q", ErrInvalidActionParams, p.TargetVersion)
	}
	return nil
}

// ApplyFirewallRuleParams holds strictly validated parameters for ACTION_APPLY_FIREWALL_RULE.
type ApplyFirewallRuleParams struct {
	Direction  FirewallDirection `json:"direction"`
	Decision   FirewallDecision  `json:"decision"`
	Protocol   TransportProtocol `json:"protocol"`
	SourceCIDR string            `json:"source_cidr"`
	Port       uint16            `json:"port"`
}

// Validate enforces closed enums, canonical IPv4/IPv6 CIDR prefixes, valid ports, and zero shell metacharacters.
func (p *ApplyFirewallRuleParams) Validate() error {
	if p == nil {
		return fmt.Errorf("%w: apply_firewall_rule parameters required", ErrInvalidActionParams)
	}
	if !p.Direction.IsValid() {
		return fmt.Errorf("%w: invalid firewall direction %q", ErrInvalidActionParams, p.Direction)
	}
	if !p.Decision.IsValid() {
		return fmt.Errorf("%w: invalid firewall decision %q", ErrInvalidActionParams, p.Decision)
	}
	if !p.Protocol.IsValid() {
		return fmt.Errorf("%w: %q", ErrInvalidProtocol, p.Protocol)
	}
	if ContainsShellMetacharacters(p.SourceCIDR) {
		return fmt.Errorf("%w in apply_firewall_rule.source_cidr", ErrShellMetacharDetected)
	}
	if !reCIDR.MatchString(p.SourceCIDR) {
		return fmt.Errorf("%w: %q", ErrInvalidCIDR, p.SourceCIDR)
	}
	prefix, err := netip.ParsePrefix(p.SourceCIDR)
	if err != nil || !prefix.IsValid() || prefix.Masked() != prefix {
		return fmt.Errorf("%w: %q (must be canonical network prefix)", ErrInvalidCIDR, p.SourceCIDR)
	}
	if p.Port == 0 {
		return fmt.Errorf("%w: apply_firewall_rule.port=0", ErrInvalidPort)
	}
	return nil
}

// ManageServiceParams holds strictly validated parameters for ACTION_MANAGE_SERVICE.
type ManageServiceParams struct {
	UnitName  string           `json:"unit_name"`
	Operation ServiceOperation `json:"operation"`
}

// Validate enforces strict systemd unit naming and a closed service operation enum.
func (p *ManageServiceParams) Validate() error {
	if p == nil {
		return fmt.Errorf("%w: manage_service parameters required", ErrInvalidActionParams)
	}
	if ContainsShellMetacharacters(p.UnitName) {
		return fmt.Errorf("%w in manage_service.unit_name", ErrShellMetacharDetected)
	}
	if !reSystemdUnit.MatchString(p.UnitName) {
		return fmt.Errorf("%w: invalid unit_name %q", ErrInvalidActionParams, p.UnitName)
	}
	if !p.Operation.IsValid() {
		return fmt.Errorf("%w: invalid service operation %q", ErrInvalidActionParams, p.Operation)
	}
	return nil
}

// ActionParameters is a tagged parameter union matching exactly one ActionType.
type ActionParameters struct {
	ReloadService      *ReloadServiceParams     `json:"reload_service,omitempty"`
	UpdatePackage      *UpdatePackageParams     `json:"update_package,omitempty"`
	ApplyFirewallRule  *ApplyFirewallRuleParams `json:"apply_firewall_rule,omitempty"`
	RevokeFirewallRule *ApplyFirewallRuleParams `json:"revoke_firewall_rule,omitempty"`
	ManageService      *ManageServiceParams     `json:"manage_service,omitempty"`
}

// ValidateFor verifies that exactly the parameter struct corresponding to action is populated and valid.
func (ap ActionParameters) ValidateFor(action ActionType) error {
	switch action {
	case ActionReloadService:
		if ap.UpdatePackage != nil || ap.ApplyFirewallRule != nil || ap.RevokeFirewallRule != nil || ap.ManageService != nil {
			return fmt.Errorf("%w: unexpected non-reload_service fields populated", ErrInvalidActionParams)
		}
		return ap.ReloadService.Validate()
	case ActionUpdatePackage:
		if ap.ReloadService != nil || ap.ApplyFirewallRule != nil || ap.RevokeFirewallRule != nil || ap.ManageService != nil {
			return fmt.Errorf("%w: unexpected non-update_package fields populated", ErrInvalidActionParams)
		}
		return ap.UpdatePackage.Validate()
	case ActionApplyFirewallRule:
		if ap.ReloadService != nil || ap.UpdatePackage != nil || ap.RevokeFirewallRule != nil || ap.ManageService != nil {
			return fmt.Errorf("%w: unexpected non-apply_firewall_rule fields populated", ErrInvalidActionParams)
		}
		return ap.ApplyFirewallRule.Validate()
	case ActionRevokeFirewallRule:
		if ap.ReloadService != nil || ap.UpdatePackage != nil || ap.ApplyFirewallRule != nil || ap.ManageService != nil {
			return fmt.Errorf("%w: unexpected non-revoke_firewall_rule fields populated", ErrInvalidActionParams)
		}
		return ap.RevokeFirewallRule.Validate()
	case ActionManageService:
		if ap.ReloadService != nil || ap.UpdatePackage != nil || ap.ApplyFirewallRule != nil || ap.RevokeFirewallRule != nil {
			return fmt.Errorf("%w: unexpected non-manage_service fields populated", ErrInvalidActionParams)
		}
		return ap.ManageService.Validate()
	default:
		return fmt.Errorf("%w: %q", ErrInvalidActionType, action)
	}
}

// SignedRemediationTask represents an offline-signed defensive action dispatched to a specific
// starfort agent. Invariant 3 requires starfort to verify the Ed25519 signature, target binding,
// nonce uniqueness, and expiration before executing the compiled action enum.
type SignedRemediationTask struct {
	TaskID        string           `json:"task_id"`
	TargetAgentID string           `json:"target_agent_id"`
	Nonce         string           `json:"nonce"`
	Action        ActionType       `json:"action"`
	Parameters    ActionParameters `json:"parameters"`
	IssuedAt      time.Time        `json:"issued_at"`
	ExpiresAt     time.Time        `json:"expires_at"`
	Signature     string           `json:"signature"` // Base64-encoded 64-byte Ed25519 signature
}

// ValidateUnsigned checks all fields of SignedRemediationTask except Signature, allowing
// pre-signing validation by offline administrative tooling.
func (t *SignedRemediationTask) ValidateUnsigned() error {
	if t == nil {
		return fmt.Errorf("%w: nil SignedRemediationTask", ErrInvalidIdentifier)
	}
	if err := validateIdentifier("task_id", t.TaskID); err != nil {
		return err
	}
	if err := validateIdentifier("target_agent_id", t.TargetAgentID); err != nil {
		return err
	}
	if ContainsShellMetacharacters(t.Nonce) {
		return fmt.Errorf("%w in nonce", ErrShellMetacharDetected)
	}
	if !reNonce.MatchString(t.Nonce) {
		return fmt.Errorf("%w: %q", ErrInvalidNonce, t.Nonce)
	}
	if !t.Action.IsValid() {
		return fmt.Errorf("%w: %q", ErrInvalidActionType, t.Action)
	}
	if err := t.Parameters.ValidateFor(t.Action); err != nil {
		return err
	}
	if t.IssuedAt.IsZero() || t.ExpiresAt.IsZero() {
		return fmt.Errorf("%w: issued_at and expires_at are required", ErrInvalidTimestamp)
	}
	if !t.ExpiresAt.After(t.IssuedAt) {
		return fmt.Errorf("%w: expires_at must be strictly after issued_at", ErrInvalidTimestamp)
	}
	return nil
}

// Validate checks all fields of SignedRemediationTask including structural validation of the
// base64-encoded Ed25519 signature. Note: cryptographic verification must still be performed via pkg/crypto.
func (t *SignedRemediationTask) Validate() error {
	if err := t.ValidateUnsigned(); err != nil {
		return err
	}
	if t.Signature == "" {
		return fmt.Errorf("%w: empty signature", ErrInvalidSignatureFormat)
	}
	rawSig, err := base64.StdEncoding.DecodeString(t.Signature)
	if err != nil || len(rawSig) != ed25519.SignatureSize {
		return fmt.Errorf("%w: expected base64-encoded %d-byte Ed25519 signature", ErrInvalidSignatureFormat, ed25519.SignatureSize)
	}
	return nil
}
