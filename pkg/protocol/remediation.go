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
	ActionReloadService         ActionType = "ACTION_RELOAD_SERVICE"
	ActionUpdatePackage         ActionType = "ACTION_UPDATE_PACKAGE"
	ActionApplyFirewallRule     ActionType = "ACTION_APPLY_FIREWALL_RULE"
	ActionRevokeFirewallRule    ActionType = "ACTION_REVOKE_FIREWALL_RULE"
	ActionManageService         ActionType = "ACTION_MANAGE_SERVICE"
	ActionK8sRolloutRestart     ActionType = "ACTION_K8S_ROLLOUT_RESTART"
	ActionK8sScaleWorkload      ActionType = "ACTION_K8S_SCALE_WORKLOAD"
	ActionK8sApplyNetworkPolicy ActionType = "ACTION_K8S_APPLY_NETWORK_POLICY"
)

// IsValid reports whether a belongs to the compiled allowlist of starfort actions.
func (a ActionType) IsValid() bool {
	switch a {
	case ActionReloadService, ActionUpdatePackage, ActionApplyFirewallRule,
		ActionRevokeFirewallRule, ActionManageService,
		ActionK8sRolloutRestart, ActionK8sScaleWorkload, ActionK8sApplyNetworkPolicy:
		return true
	default:
		return false
	}
}

// K8sWorkloadKind enumerates supported Kubernetes workload controllers for Blue remediation actions.
type K8sWorkloadKind string

const (
	K8sKindDeployment  K8sWorkloadKind = "Deployment"
	K8sKindDaemonSet   K8sWorkloadKind = "DaemonSet"
	K8sKindStatefulSet K8sWorkloadKind = "StatefulSet"
)

// IsValid reports whether k is a supported K8sWorkloadKind.
func (k K8sWorkloadKind) IsValid() bool {
	switch k {
	case K8sKindDeployment, K8sKindDaemonSet, K8sKindStatefulSet:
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

// K8sRolloutRestartParams holds strictly validated parameters for ACTION_K8S_ROLLOUT_RESTART.
type K8sRolloutRestartParams struct {
	Namespace string          `json:"namespace"`
	Kind      K8sWorkloadKind `json:"kind"`
	Name      string          `json:"name"`
}

// Validate enforces strict RFC 1123 Kubernetes names and supported workload kinds.
func (p *K8sRolloutRestartParams) Validate() error {
	if p == nil {
		return fmt.Errorf("%w: k8s_rollout_restart parameters required", ErrInvalidActionParams)
	}
	if ContainsShellMetacharacters(p.Namespace) || ContainsShellMetacharacters(p.Name) {
		return fmt.Errorf("%w in k8s_rollout_restart", ErrShellMetacharDetected)
	}
	if !reK8sName.MatchString(p.Namespace) {
		return fmt.Errorf("%w: invalid kubernetes namespace %q", ErrInvalidActionParams, p.Namespace)
	}
	if !p.Kind.IsValid() {
		return fmt.Errorf("%w: invalid kubernetes workload kind %q", ErrInvalidActionParams, p.Kind)
	}
	if !reK8sName.MatchString(p.Name) {
		return fmt.Errorf("%w: invalid kubernetes workload name %q", ErrInvalidActionParams, p.Name)
	}
	return nil
}

// K8sScaleWorkloadParams holds strictly validated parameters for ACTION_K8S_SCALE_WORKLOAD.
type K8sScaleWorkloadParams struct {
	Namespace string          `json:"namespace"`
	Kind      K8sWorkloadKind `json:"kind"` // Deployment or StatefulSet only
	Name      string          `json:"name"`
	Replicas  int             `json:"replicas"` // 0..100
}

// Validate enforces scalable workload kinds, RFC 1123 names, and bounded replica counts (0..100).
func (p *K8sScaleWorkloadParams) Validate() error {
	if p == nil {
		return fmt.Errorf("%w: k8s_scale_workload parameters required", ErrInvalidActionParams)
	}
	if ContainsShellMetacharacters(p.Namespace) || ContainsShellMetacharacters(p.Name) {
		return fmt.Errorf("%w in k8s_scale_workload", ErrShellMetacharDetected)
	}
	if !reK8sName.MatchString(p.Namespace) {
		return fmt.Errorf("%w: invalid kubernetes namespace %q", ErrInvalidActionParams, p.Namespace)
	}
	if p.Kind != K8sKindDeployment && p.Kind != K8sKindStatefulSet {
		return fmt.Errorf("%w: k8s_scale_workload supports Deployment or StatefulSet only (got %q)", ErrInvalidActionParams, p.Kind)
	}
	if !reK8sName.MatchString(p.Name) {
		return fmt.Errorf("%w: invalid kubernetes workload name %q", ErrInvalidActionParams, p.Name)
	}
	if p.Replicas < 0 || p.Replicas > 100 {
		return fmt.Errorf("%w: replicas must be in range 0..100 (got %d)", ErrInvalidActionParams, p.Replicas)
	}
	return nil
}

// K8sApplyNetworkPolicyParams holds strictly validated parameters for ACTION_K8S_APPLY_NETWORK_POLICY.
type K8sApplyNetworkPolicyParams struct {
	Namespace        string `json:"namespace"`
	PolicyName       string `json:"policy_name"`
	PodSelectorKey   string `json:"pod_selector_key"`
	PodSelectorValue string `json:"pod_selector_value"`
	DenyIngress      bool   `json:"deny_ingress"`
	DenyEgress       bool   `json:"deny_egress"`
}

// Validate enforces RFC 1123 names, label syntax, and at least one deny rule.
func (p *K8sApplyNetworkPolicyParams) Validate() error {
	if p == nil {
		return fmt.Errorf("%w: k8s_apply_network_policy parameters required", ErrInvalidActionParams)
	}
	if ContainsShellMetacharacters(p.Namespace) || ContainsShellMetacharacters(p.PolicyName) ||
		ContainsShellMetacharacters(p.PodSelectorKey) || ContainsShellMetacharacters(p.PodSelectorValue) {
		return fmt.Errorf("%w in k8s_apply_network_policy", ErrShellMetacharDetected)
	}
	if !reK8sName.MatchString(p.Namespace) {
		return fmt.Errorf("%w: invalid kubernetes namespace %q", ErrInvalidActionParams, p.Namespace)
	}
	if !reK8sName.MatchString(p.PolicyName) {
		return fmt.Errorf("%w: invalid network policy name %q", ErrInvalidActionParams, p.PolicyName)
	}
	if !reK8sLabelKey.MatchString(p.PodSelectorKey) {
		return fmt.Errorf("%w: invalid pod_selector_key %q", ErrInvalidActionParams, p.PodSelectorKey)
	}
	if !reK8sLabelValue.MatchString(p.PodSelectorValue) {
		return fmt.Errorf("%w: invalid pod_selector_value %q", ErrInvalidActionParams, p.PodSelectorValue)
	}
	if !p.DenyIngress && !p.DenyEgress {
		return fmt.Errorf("%w: at least one of deny_ingress or deny_egress must be true", ErrInvalidActionParams)
	}
	return nil
}

// ActionParameters is a tagged parameter union matching exactly one ActionType.
type ActionParameters struct {
	ReloadService         *ReloadServiceParams         `json:"reload_service,omitempty"`
	UpdatePackage         *UpdatePackageParams         `json:"update_package,omitempty"`
	ApplyFirewallRule     *ApplyFirewallRuleParams     `json:"apply_firewall_rule,omitempty"`
	RevokeFirewallRule    *ApplyFirewallRuleParams     `json:"revoke_firewall_rule,omitempty"`
	ManageService         *ManageServiceParams         `json:"manage_service,omitempty"`
	K8sRolloutRestart     *K8sRolloutRestartParams     `json:"k8s_rollout_restart,omitempty"`
	K8sScaleWorkload      *K8sScaleWorkloadParams      `json:"k8s_scale_workload,omitempty"`
	K8sApplyNetworkPolicy *K8sApplyNetworkPolicyParams `json:"k8s_apply_network_policy,omitempty"`
}

// ValidateFor verifies that exactly the parameter struct corresponding to action is populated and valid.
func (ap ActionParameters) ValidateFor(action ActionType) error {
	count := 0
	if ap.ReloadService != nil {
		count++
	}
	if ap.UpdatePackage != nil {
		count++
	}
	if ap.ApplyFirewallRule != nil {
		count++
	}
	if ap.RevokeFirewallRule != nil {
		count++
	}
	if ap.ManageService != nil {
		count++
	}
	if ap.K8sRolloutRestart != nil {
		count++
	}
	if ap.K8sScaleWorkload != nil {
		count++
	}
	if ap.K8sApplyNetworkPolicy != nil {
		count++
	}
	switch action {
	case ActionReloadService:
		if count != 1 || ap.ReloadService == nil {
			return fmt.Errorf("%w: expected only reload_service parameters", ErrInvalidActionParams)
		}
		return ap.ReloadService.Validate()
	case ActionUpdatePackage:
		if count != 1 || ap.UpdatePackage == nil {
			return fmt.Errorf("%w: expected only update_package parameters", ErrInvalidActionParams)
		}
		return ap.UpdatePackage.Validate()
	case ActionApplyFirewallRule:
		if count != 1 || ap.ApplyFirewallRule == nil {
			return fmt.Errorf("%w: expected only apply_firewall_rule parameters", ErrInvalidActionParams)
		}
		return ap.ApplyFirewallRule.Validate()
	case ActionRevokeFirewallRule:
		if count != 1 || ap.RevokeFirewallRule == nil {
			return fmt.Errorf("%w: expected only revoke_firewall_rule parameters", ErrInvalidActionParams)
		}
		return ap.RevokeFirewallRule.Validate()
	case ActionManageService:
		if count != 1 || ap.ManageService == nil {
			return fmt.Errorf("%w: expected only manage_service parameters", ErrInvalidActionParams)
		}
		return ap.ManageService.Validate()
	case ActionK8sRolloutRestart:
		if count != 1 || ap.K8sRolloutRestart == nil {
			return fmt.Errorf("%w: expected only k8s_rollout_restart parameters", ErrInvalidActionParams)
		}
		return ap.K8sRolloutRestart.Validate()
	case ActionK8sScaleWorkload:
		if count != 1 || ap.K8sScaleWorkload == nil {
			return fmt.Errorf("%w: expected only k8s_scale_workload parameters", ErrInvalidActionParams)
		}
		return ap.K8sScaleWorkload.Validate()
	case ActionK8sApplyNetworkPolicy:
		if count != 1 || ap.K8sApplyNetworkPolicy == nil {
			return fmt.Errorf("%w: expected only k8s_apply_network_policy parameters", ErrInvalidActionParams)
		}
		return ap.K8sApplyNetworkPolicy.Validate()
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
