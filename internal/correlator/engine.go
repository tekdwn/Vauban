// Package correlator implements Vauban's inside-out security correlation engine,
// cross-referencing internal starfort HostInventory snapshots and admin-authored
// HostExposurePolicies against external sapper PerimeterAuditReport observations.
package correlator

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/tekdwn/Vauban/internal/store"
	"github.com/tekdwn/Vauban/pkg/protocol"
)

const (
	// CertExpiryWarningWindow flags public TLS certificates expiring within 14 days.
	CertExpiryWarningWindow = 14 * 24 * time.Hour
)

// Engine correlates internal inventories and policies with external perimeter reports
// and schedules automated verification jobs after remediation task completion.
type Engine struct {
	store *store.Store
	nowFn func() time.Time
}

// New constructs a correlation Engine backed by st.
func New(st *store.Store, nowFn func() time.Time) *Engine {
	if nowFn == nil {
		nowFn = time.Now
	}
	return &Engine{
		store: st,
		nowFn: nowFn,
	}
}

type hostContext struct {
	inventory *protocol.HostInventory
	policy    *protocol.HostExposurePolicy
}

// CorrelationDelta captures active open findings alongside newly opened and newly resolved
// finding transitions produced by a correlation pass so control-plane SSE streams and
// webhooks fire only on genuine state transitions.
type CorrelationDelta struct {
	OpenFindings  []protocol.SecurityFinding
	NewlyOpened   []protocol.SecurityFinding
	NewlyResolved []protocol.SecurityFinding
}

var portPostureDriftRules = []string{
	"tls_protocol",
	"tls_cert_expiry",
	"http_security_headers",
	"cors_misconfig",
	"insecure_cookie",
	"ssh_root_login_exposed",
	"ssh_password_auth_exposed",
}

// CorrelateAll evaluates latest HostInventory snapshots, admin HostExposurePolicies,
// and latest server-ordered merged PerimeterAuditReports to upsert active findings
// and resolve fixed ones.
func (e *Engine) CorrelateAll(ctx context.Context) ([]protocol.SecurityFinding, error) {
	delta, err := e.CorrelateAllWithDelta(ctx)
	if err != nil {
		return nil, err
	}
	return delta.OpenFindings, nil
}

var k8sInventoryRules = []string{
	"k8s_privileged_workload",
	"k8s_host_network_workload",
	"k8s_ingress_no_tls",
}

func isK8sInventoryRule(rule string) bool {
	return slices.Contains(k8sInventoryRules, rule)
}

func isSkippedHostNetworkNamespace(ns string) bool {
	switch strings.ToLower(strings.TrimSpace(ns)) {
	case "kube-system", "vauban-system":
		return true
	default:
		return false
	}
}

// CorrelateAllWithDelta evaluates all stored inventories, policies, and merged perimeter
// reports and returns open findings alongside newly opened and newly resolved transitions.
func (e *Engine) CorrelateAllWithDelta(ctx context.Context) (CorrelationDelta, error) {
	inventories, policies, targetIndex, err := e.loadCorrelationState(ctx)
	if err != nil {
		return CorrelationDelta{}, err
	}
	reports, err := e.store.ListLatestPerimeterReports(ctx)
	if err != nil {
		return CorrelationDelta{}, fmt.Errorf("correlator: list perimeter reports: %w", err)
	}
	existingOpen, err := e.store.ListFindings(ctx, string(protocol.FindingStatusOpen))
	if err != nil {
		return CorrelationDelta{}, fmt.Errorf("correlator: list open findings: %w", err)
	}

	polByAgent := make(map[string]*protocol.HostExposurePolicy, len(policies))
	for i := range policies {
		pol := policies[i]
		polByAgent[pol.AgentID] = &pol
	}

	var delta CorrelationDelta
	for _, inv := range inventories {
		if err := e.evaluateKubernetesInventory(ctx, inv, polByAgent[inv.AgentID], existingOpen, &delta); err != nil {
			return CorrelationDelta{}, err
		}
	}
	for _, rep := range reports {
		hc := targetIndex[strings.ToLower(strings.TrimSpace(rep.TargetHost))]
		if err := e.evaluateReport(ctx, rep, hc, existingOpen, &delta); err != nil {
			return CorrelationDelta{}, err
		}
	}

	openNow, err := e.store.ListFindings(ctx, string(protocol.FindingStatusOpen))
	if err != nil {
		return CorrelationDelta{}, err
	}
	delta.OpenFindings = openNow
	return delta, nil
}

// CorrelateInventory evaluates Kubernetes workload and ingress posture rules for a single
// starfort HostInventory snapshot and auto-resolves prior K8s inventory findings for inv.AgentID
// that are no longer active.
func (e *Engine) CorrelateInventory(ctx context.Context, inv protocol.HostInventory) (CorrelationDelta, error) {
	var pol *protocol.HostExposurePolicy
	if loadedPol, err := e.store.GetHostPolicy(ctx, inv.AgentID); err == nil {
		pol = loadedPol
	} else if !errors.Is(err, store.ErrNotFound) {
		return CorrelationDelta{}, fmt.Errorf("correlator: get host policy: %w", err)
	}
	existingOpen, err := e.store.ListFindings(ctx, string(protocol.FindingStatusOpen))
	if err != nil {
		return CorrelationDelta{}, fmt.Errorf("correlator: list open findings: %w", err)
	}

	var delta CorrelationDelta
	if err := e.evaluateKubernetesInventory(ctx, inv, pol, existingOpen, &delta); err != nil {
		return CorrelationDelta{}, err
	}

	openNow, err := e.store.ListFindings(ctx, string(protocol.FindingStatusOpen))
	if err != nil {
		return CorrelationDelta{}, err
	}
	delta.OpenFindings = openNow
	return delta, nil
}

// CorrelateReport evaluates a single newly ingested (potentially partial) PerimeterAuditReport
// against stored policies and inventories without falsely resolving findings on ports omitted
// from rep.
func (e *Engine) CorrelateReport(ctx context.Context, rep protocol.PerimeterAuditReport) (CorrelationDelta, error) {
	targetIndex, err := e.loadTargetIndex(ctx)
	if err != nil {
		return CorrelationDelta{}, err
	}
	existingOpen, err := e.store.ListFindings(ctx, string(protocol.FindingStatusOpen))
	if err != nil {
		return CorrelationDelta{}, fmt.Errorf("correlator: list open findings: %w", err)
	}

	var delta CorrelationDelta
	hc := targetIndex[strings.ToLower(strings.TrimSpace(rep.TargetHost))]
	if err := e.evaluateReport(ctx, rep, hc, existingOpen, &delta); err != nil {
		return CorrelationDelta{}, err
	}

	openNow, err := e.store.ListFindings(ctx, string(protocol.FindingStatusOpen))
	if err != nil {
		return CorrelationDelta{}, err
	}
	delta.OpenFindings = openNow
	return delta, nil
}

func (e *Engine) loadTargetIndex(ctx context.Context) (map[string]*hostContext, error) {
	_, _, targetIndex, err := e.loadCorrelationState(ctx)
	return targetIndex, err
}

func (e *Engine) loadCorrelationState(ctx context.Context) ([]protocol.HostInventory, []protocol.HostExposurePolicy, map[string]*hostContext, error) {
	inventories, err := e.store.ListHostInventories(ctx)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("correlator: list inventories: %w", err)
	}
	policies, err := e.store.ListHostPolicies(ctx)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("correlator: list policies: %w", err)
	}

	invByAgent := make(map[string]*protocol.HostInventory, len(inventories))
	for i := range inventories {
		inv := inventories[i]
		invByAgent[inv.AgentID] = &inv
	}

	// Build deterministic target -> hostContext index ONLY from admin-authored
	// HostExposurePolicies (never from self-reported agent hostnames or socket IPs,
	// preventing a compromised starfort from hijacking another host's target).
	targetIndex := make(map[string]*hostContext)
	for i := range policies {
		pol := policies[i]
		hc := &hostContext{
			inventory: invByAgent[pol.AgentID],
			policy:    &pol,
		}
		for _, ext := range pol.ExternalTargets {
			norm := strings.ToLower(strings.TrimSpace(ext))
			if norm != "" {
				targetIndex[norm] = hc
			}
		}
	}
	return inventories, policies, targetIndex, nil
}

func (e *Engine) recordOpen(ctx context.Context, f protocol.SecurityFinding, delta *CorrelationDelta) error {
	newlyOpened, err := e.store.UpsertFindingWithTransition(ctx, f)
	if err != nil {
		return err
	}
	if newlyOpened && delta != nil {
		delta.NewlyOpened = append(delta.NewlyOpened, f)
	}
	return nil
}

func (e *Engine) recordResolve(ctx context.Context, findingID string, resolvedAt time.Time, reportJobID string, delta *CorrelationDelta) error {
	resolved, newlyResolved, err := e.store.ResolveFindingWithTransition(ctx, findingID, resolvedAt, reportJobID)
	if err != nil {
		return err
	}
	if newlyResolved && resolved != nil && delta != nil {
		delta.NewlyResolved = append(delta.NewlyResolved, *resolved)
	}
	return nil
}

func (e *Engine) evaluateReport(
	ctx context.Context,
	rep protocol.PerimeterAuditReport,
	hc *hostContext,
	existingOpen []protocol.SecurityFinding,
	delta *CorrelationDelta,
) error {
	var agentID, hostname string
	intendedPublic := make(map[uint16]bool)
	listeningTCP := make(map[uint16]protocol.ListeningSocket)

	if hc != nil {
		if hc.policy != nil {
			agentID = hc.policy.AgentID
			for _, p := range hc.policy.IntendedPublicPorts {
				intendedPublic[p] = true
			}
		}
		if hc.inventory != nil {
			hostname = hc.inventory.Hostname
			for _, sock := range hc.inventory.ListeningSockets {
				if sock.Protocol == protocol.ProtocolTCP {
					listeningTCP[sock.Port] = sock
				}
			}
		}
	}

	// Always evaluate certificate expiry and finding timestamps against authoritative server time.
	refTime := e.nowFn().UTC()

	// 1. Unexpected Exposure checks:
	// Any externally reachable port that is NOT marked intended_public in admin policy is flagged,
	// even if no host is mapped yet or if a compromised starfort omits the socket from its inventory.
	// Ports 6443 (Kubernetes API server) and 10250 (Kubelet API) escalate to dedicated CRITICAL findings.
	for _, pr := range rep.PortResults {
		genericFindingID := unexpectedExposureID(rep.TargetHost, pr.Port)
		k8sRule, k8sTitle := k8sExposedPortRule(pr.Port, rep.TargetHost)
		findingID := genericFindingID
		ruleName := "unintended_public_port"
		severity := protocol.SeverityHigh
		title := fmt.Sprintf("Unexpected external exposure on TCP port %d", pr.Port)
		if k8sRule != "" {
			findingID = k8sExposureFindingID(rep.TargetHost, pr.Port, k8sRule)
			ruleName = k8sRule
			severity = protocol.SeverityCritical
			title = k8sTitle
		}

		if pr.Reachable && !intendedPublic[pr.Port] {
			sock, isListeningOnHost := listeningTCP[pr.Port]
			var detail string
			switch {
			case k8sRule == "k8s_api_exposed":
				detail = fmt.Sprintf(
					"Kubernetes API server port 6443 is externally reachable on %s without an intended_public exposure policy%s.",
					rep.TargetHost, k8sHostSuffix(hc, agentID, hostname),
				)
			case k8sRule == "k8s_kubelet_exposed":
				detail = fmt.Sprintf(
					"Kubernetes Kubelet API port 10250 is externally reachable on %s without an intended_public exposure policy%s.",
					rep.TargetHost, k8sHostSuffix(hc, agentID, hostname),
				)
			case isListeningOnHost && sock.ProcessName != "":
				detail = fmt.Sprintf(
					"Port %d (confirmed internal listener %q on %s) is externally reachable via %s and is not marked intended_public.",
					pr.Port, sock.ProcessName, nonEmpty(hostname, agentID), rep.TargetHost,
				)
			case isListeningOnHost:
				detail = fmt.Sprintf(
					"Port %d (confirmed internal TCP listener on %s) is externally reachable via %s and is not marked intended_public.",
					pr.Port, nonEmpty(hostname, agentID), rep.TargetHost,
				)
			case hc != nil && hc.inventory != nil:
				detail = fmt.Sprintf(
					"Port %d is externally reachable via %s (mapped to %s, though absent from reported host sockets) and is not marked intended_public.",
					pr.Port, rep.TargetHost, agentID,
				)
			default:
				detail = fmt.Sprintf(
					"Port %d is externally reachable on %s without an intended_public exposure policy.",
					pr.Port, rep.TargetHost,
				)
			}

			f := protocol.SecurityFinding{
				FindingID:    findingID,
				Category:     protocol.FindingUnexpectedExposure,
				Rule:         ruleName,
				Severity:     severity,
				Status:       protocol.FindingStatusOpen,
				AgentID:      agentID,
				Hostname:     hostname,
				TargetHost:   rep.TargetHost,
				Port:         pr.Port,
				Title:        title,
				Description:  detail,
				FirstSeenAt:  refTime,
				LastSeenAt:   refTime,
				LastReportID: rep.JobID,
			}
			if err := e.recordOpen(ctx, f, delta); err != nil {
				return err
			}
			if k8sRule != "" {
				// Clean up any legacy generic unintended_public_port finding if one existed.
				if err := e.recordResolve(ctx, genericFindingID, refTime, rep.JobID, delta); err != nil {
					return err
				}
			}
		} else {
			if err := e.recordResolve(ctx, findingID, refTime, rep.JobID, delta); err != nil {
				return err
			}
			if k8sRule != "" {
				if err := e.recordResolve(ctx, genericFindingID, refTime, rep.JobID, delta); err != nil {
					return err
				}
			}
		}

		// When a port is confirmed externally unreachable (e.g., blocked by firewall remediation),
		// sapper cannot and does not emit TLSFindings/HTTPFindings/SSHFindings for it; resolve any prior
		// external posture drift or exposed path findings recorded while that port was exposed.
		if !pr.Reachable {
			for _, rule := range portPostureDriftRules {
				if err := e.recordResolve(ctx, postureDriftID(rep.TargetHost, pr.Port, rule), refTime, rep.JobID, delta); err != nil {
					return err
				}
			}
			for _, of := range existingOpen {
				if strings.EqualFold(of.TargetHost, rep.TargetHost) && of.Port == pr.Port && of.Rule == "exposed_sensitive_path" {
					if err := e.recordResolve(ctx, of.FindingID, refTime, rep.JobID, delta); err != nil {
						return err
					}
				}
			}
		}
	}

	// 2. Posture Drift: TLS protocol version / chain & certificate 14-day expiration window.
	for _, tf := range rep.TLSFindings {
		protoFindingID := postureDriftID(rep.TargetHost, tf.Port, "tls_protocol")
		validTLSVersion := tf.ProtocolVersion == "TLS 1.2" || tf.ProtocolVersion == "TLS 1.3"
		if !validTLSVersion || !tf.VerifiedChain {
			reason := fmt.Sprintf("negotiated %q", tf.ProtocolVersion)
			if !tf.VerifiedChain {
				reason += " with unverified certificate chain"
			}
			f := protocol.SecurityFinding{
				FindingID:    protoFindingID,
				Category:     protocol.FindingPostureDrift,
				Rule:         "tls_protocol",
				Severity:     protocol.SeverityHigh,
				Status:       protocol.FindingStatusOpen,
				AgentID:      agentID,
				Hostname:     hostname,
				TargetHost:   rep.TargetHost,
				Port:         tf.Port,
				Title:        fmt.Sprintf("Weak or unverified TLS configuration on %s:%d", rep.TargetHost, tf.Port),
				Description:  fmt.Sprintf("Endpoint %s:%d failed baseline TLS 1.2+/1.3 posture requirements (%s).", rep.TargetHost, tf.Port, reason),
				FirstSeenAt:  refTime,
				LastSeenAt:   refTime,
				LastReportID: rep.JobID,
			}
			if err := e.recordOpen(ctx, f, delta); err != nil {
				return err
			}
		} else {
			if err := e.recordResolve(ctx, protoFindingID, refTime, rep.JobID, delta); err != nil {
				return err
			}
		}

		expiryFindingID := postureDriftID(rep.TargetHost, tf.Port, "tls_cert_expiry")
		remaining := tf.ExpiresAt.Sub(refTime)
		if tf.Expired || remaining <= CertExpiryWarningWindow {
			sev := protocol.SeverityHigh
			statusDesc := fmt.Sprintf("expires in %.1f days (%s)", remaining.Hours()/24.0, tf.ExpiresAt.UTC().Format(time.RFC3339))
			if tf.Expired || remaining <= 0 {
				sev = protocol.SeverityCritical
				statusDesc = fmt.Sprintf("expired at %s", tf.ExpiresAt.UTC().Format(time.RFC3339))
			}
			f := protocol.SecurityFinding{
				FindingID:    expiryFindingID,
				Category:     protocol.FindingPostureDrift,
				Rule:         "tls_cert_expiry",
				Severity:     sev,
				Status:       protocol.FindingStatusOpen,
				AgentID:      agentID,
				Hostname:     hostname,
				TargetHost:   rep.TargetHost,
				Port:         tf.Port,
				Title:        fmt.Sprintf("TLS certificate expiring or expired on %s:%d", rep.TargetHost, tf.Port),
				Description:  fmt.Sprintf("Certificate issued by %q on %s:%d %s (threshold: 14 days).", tf.Issuer, rep.TargetHost, tf.Port, statusDesc),
				FirstSeenAt:  refTime,
				LastSeenAt:   refTime,
				LastReportID: rep.JobID,
			}
			if err := e.recordOpen(ctx, f, delta); err != nil {
				return err
			}
		} else {
			if err := e.recordResolve(ctx, expiryFindingID, refTime, rep.JobID, delta); err != nil {
				return err
			}
		}
	}

	// 3. HTTP security headers, CORS misconfiguration, insecure cookie flags, and exposed sensitive paths.
	for _, hf := range rep.HTTPFindings {
		hdrFindingID := postureDriftID(rep.TargetHost, hf.Port, "http_security_headers")
		var missing []string
		if !hf.HSTS.Present {
			missing = append(missing, "Strict-Transport-Security")
		}
		if !hf.CSP.Present {
			missing = append(missing, "Content-Security-Policy")
		}
		if !hf.XFrameOptions.Present {
			missing = append(missing, "X-Frame-Options")
		}
		if !hf.XContentTypeOptions.Present {
			missing = append(missing, "X-Content-Type-Options")
		}

		if len(missing) > 0 {
			bannerNote := ""
			if hf.ServerBannerExposed && hf.ServerBanner != "" {
				bannerNote = fmt.Sprintf(" Server banner is also exposed (%q).", hf.ServerBanner)
			}
			f := protocol.SecurityFinding{
				FindingID:    hdrFindingID,
				Category:     protocol.FindingPostureDrift,
				Rule:         "http_security_headers",
				Severity:     protocol.SeverityMedium,
				Status:       protocol.FindingStatusOpen,
				AgentID:      agentID,
				Hostname:     hostname,
				TargetHost:   rep.TargetHost,
				Port:         hf.Port,
				Title:        fmt.Sprintf("Missing baseline HTTP security headers on %s:%d", rep.TargetHost, hf.Port),
				Description:  fmt.Sprintf("Endpoint %s:%d is missing required headers: %s.%s", rep.TargetHost, hf.Port, strings.Join(missing, ", "), bannerNote),
				FirstSeenAt:  refTime,
				LastSeenAt:   refTime,
				LastReportID: rep.JobID,
			}
			if err := e.recordOpen(ctx, f, delta); err != nil {
				return err
			}
		} else {
			if err := e.recordResolve(ctx, hdrFindingID, refTime, rep.JobID, delta); err != nil {
				return err
			}
		}

		// 3b. CORS wildcard/reflection with credentials.
		corsID := postureDriftID(rep.TargetHost, hf.Port, "cors_misconfig")
		if hf.CORSWildcardCredentials {
			f := protocol.SecurityFinding{
				FindingID:    corsID,
				Category:     protocol.FindingPostureDrift,
				Rule:         "cors_misconfig",
				Severity:     protocol.SeverityHigh,
				Status:       protocol.FindingStatusOpen,
				AgentID:      agentID,
				Hostname:     hostname,
				TargetHost:   rep.TargetHost,
				Port:         hf.Port,
				Title:        fmt.Sprintf("Permissive CORS policy with credentials on %s:%d", rep.TargetHost, hf.Port),
				Description:  fmt.Sprintf("Endpoint %s:%d allows cross-origin requests with credentials enabled.", rep.TargetHost, hf.Port),
				FirstSeenAt:  refTime,
				LastSeenAt:   refTime,
				LastReportID: rep.JobID,
			}
			if err := e.recordOpen(ctx, f, delta); err != nil {
				return err
			}
		} else {
			if err := e.recordResolve(ctx, corsID, refTime, rep.JobID, delta); err != nil {
				return err
			}
		}

		// 3c. Insecure cookie flags (cookie names only; never cookie values).
		cookieID := postureDriftID(rep.TargetHost, hf.Port, "insecure_cookie")
		if len(hf.InsecureCookies) > 0 {
			names := strings.Join(hf.InsecureCookies, ", ")
			f := protocol.SecurityFinding{
				FindingID:    cookieID,
				Category:     protocol.FindingPostureDrift,
				Rule:         "insecure_cookie",
				Severity:     protocol.SeverityMedium,
				Status:       protocol.FindingStatusOpen,
				AgentID:      agentID,
				Hostname:     hostname,
				TargetHost:   rep.TargetHost,
				Port:         hf.Port,
				Title:        fmt.Sprintf("Cookies missing security attributes on %s:%d", rep.TargetHost, hf.Port),
				Description:  fmt.Sprintf("Endpoint %s:%d set cookies without required Secure/HttpOnly/SameSite attributes: %s.", rep.TargetHost, hf.Port, names),
				FirstSeenAt:  refTime,
				LastSeenAt:   refTime,
				LastReportID: rep.JobID,
			}
			if err := e.recordOpen(ctx, f, delta); err != nil {
				return err
			}
		} else {
			if err := e.recordResolve(ctx, cookieID, refTime, rep.JobID, delta); err != nil {
				return err
			}
		}

		// 3d. Exposed sensitive HTTP paths (/.env, /.git/HEAD -> CRITICAL; /metrics, /swagger.json, /actuator/health -> HIGH).
		activePathIDs := make(map[string]struct{}, len(hf.ExposedPaths))
		for _, ep := range hf.ExposedPaths {
			pathID := exposedPathFindingID(rep.TargetHost, hf.Port, ep.Path)
			activePathIDs[pathID] = struct{}{}
			sev := exposedPathSeverity(ep.Path)
			desc := fmt.Sprintf("Sensitive HTTP path %s on %s:%d responded with HTTP %d.", ep.Path, rep.TargetHost, hf.Port, ep.StatusCode)
			if ep.Evidence != "" {
				desc = fmt.Sprintf("Sensitive HTTP path %s on %s:%d responded with HTTP %d (%s).", ep.Path, rep.TargetHost, hf.Port, ep.StatusCode, ep.Evidence)
			}
			f := protocol.SecurityFinding{
				FindingID:    pathID,
				Category:     protocol.FindingUnexpectedExposure,
				Rule:         "exposed_sensitive_path",
				Severity:     sev,
				Status:       protocol.FindingStatusOpen,
				AgentID:      agentID,
				Hostname:     hostname,
				TargetHost:   rep.TargetHost,
				Port:         hf.Port,
				Title:        fmt.Sprintf("Exposed sensitive HTTP path %s on %s:%d", ep.Path, rep.TargetHost, hf.Port),
				Description:  desc,
				FirstSeenAt:  refTime,
				LastSeenAt:   refTime,
				LastReportID: rep.JobID,
			}
			if err := e.recordOpen(ctx, f, delta); err != nil {
				return err
			}
		}
		for _, of := range existingOpen {
			if strings.EqualFold(of.TargetHost, rep.TargetHost) && of.Port == hf.Port && of.Rule == "exposed_sensitive_path" {
				if _, stillExposed := activePathIDs[of.FindingID]; !stillExposed {
					if err := e.recordResolve(ctx, of.FindingID, refTime, rep.JobID, delta); err != nil {
						return err
					}
				}
			}
		}
	}

	// 4. Inside-out SSH correlation (external SSH reachability + internal starfort sshd hardening posture).
	sshBannerByPort := make(map[uint16]protocol.SSHBannerMetadata, len(rep.SSHFindings))
	reachByPort := make(map[uint16]bool, len(rep.PortResults)+len(rep.SSHFindings))
	for _, pr := range rep.PortResults {
		reachByPort[pr.Port] = pr.Reachable
	}
	for _, sf := range rep.SSHFindings {
		sshBannerByPort[sf.Port] = sf
		if _, hasReach := reachByPort[sf.Port]; !hasReach {
			reachByPort[sf.Port] = true
		}
	}

	var sshPorts []uint16
	for port := range reachByPort {
		_, hasBanner := sshBannerByPort[port]
		if port == 22 || port == 2222 || hasBanner {
			sshPorts = append(sshPorts, port)
		}
	}
	slices.Sort(sshPorts)

	var sshCfg *protocol.SSHHardeningCheck
	if hc != nil && hc.inventory != nil && hc.inventory.Hardening != nil {
		sshCfg = hc.inventory.Hardening.SSHConfig
	}

	for _, port := range sshPorts {
		rootID := postureDriftID(rep.TargetHost, port, "ssh_root_login_exposed")
		pwID := postureDriftID(rep.TargetHost, port, "ssh_password_auth_exposed")

		if !reachByPort[port] {
			if err := e.recordResolve(ctx, rootID, refTime, rep.JobID, delta); err != nil {
				return err
			}
			if err := e.recordResolve(ctx, pwID, refTime, rep.JobID, delta); err != nil {
				return err
			}
			continue
		}

		if sshCfg == nil {
			continue
		}

		bannerNote := ""
		if sf, ok := sshBannerByPort[port]; ok && sf.Banner != "" {
			bannerNote = fmt.Sprintf(" (external banner %q)", sf.Banner)
		}

		if strings.EqualFold(strings.TrimSpace(sshCfg.PermitRootLogin), "yes") {
			f := protocol.SecurityFinding{
				FindingID:    rootID,
				Category:     protocol.FindingPostureDrift,
				Rule:         "ssh_root_login_exposed",
				Severity:     protocol.SeverityCritical,
				Status:       protocol.FindingStatusOpen,
				AgentID:      agentID,
				Hostname:     hostname,
				TargetHost:   rep.TargetHost,
				Port:         port,
				Title:        fmt.Sprintf("Externally reachable SSH permits root login on %s:%d", rep.TargetHost, port),
				Description:  fmt.Sprintf("SSH port %d on %s is externally reachable%s while internal host %s reports PermitRootLogin=yes.", port, rep.TargetHost, bannerNote, nonEmpty(hostname, agentID)),
				FirstSeenAt:  refTime,
				LastSeenAt:   refTime,
				LastReportID: rep.JobID,
			}
			if err := e.recordOpen(ctx, f, delta); err != nil {
				return err
			}
		} else {
			if err := e.recordResolve(ctx, rootID, refTime, rep.JobID, delta); err != nil {
				return err
			}
		}

		if strings.EqualFold(strings.TrimSpace(sshCfg.PasswordAuthentication), "yes") {
			f := protocol.SecurityFinding{
				FindingID:    pwID,
				Category:     protocol.FindingPostureDrift,
				Rule:         "ssh_password_auth_exposed",
				Severity:     protocol.SeverityHigh,
				Status:       protocol.FindingStatusOpen,
				AgentID:      agentID,
				Hostname:     hostname,
				TargetHost:   rep.TargetHost,
				Port:         port,
				Title:        fmt.Sprintf("Externally reachable SSH allows password authentication on %s:%d", rep.TargetHost, port),
				Description:  fmt.Sprintf("SSH port %d on %s is externally reachable%s while internal host %s reports PasswordAuthentication=yes.", port, rep.TargetHost, bannerNote, nonEmpty(hostname, agentID)),
				FirstSeenAt:  refTime,
				LastSeenAt:   refTime,
				LastReportID: rep.JobID,
			}
			if err := e.recordOpen(ctx, f, delta); err != nil {
				return err
			}
		} else {
			if err := e.recordResolve(ctx, pwID, refTime, rep.JobID, delta); err != nil {
				return err
			}
		}
	}

	return nil
}

// OnRemediationCompleted automatically enqueues targeted verification PerimeterAuditJobs
// for sapper whenever a starfort agent successfully completes a SignedRemediationTask.
//
// Security boundary (Invariant 2): Verification jobs NEVER read or include internal
// HostInventory hostnames or internal/loopback listening socket lists. Only external
// targets explicitly declared in admin HostExposurePolicy.ExternalTargets are audited.
func (e *Engine) OnRemediationCompleted(
	ctx context.Context,
	task protocol.SignedRemediationTask,
	res protocol.RemediationTaskResult,
) ([]protocol.PerimeterAuditJob, error) {
	if res.Status != protocol.TaskStatusSucceeded {
		return nil, nil
	}

	pol, err := e.store.GetHostPolicy(ctx, task.TargetAgentID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			// No public external target policy exists for this internal host; do not leak
			// internal hostnames or internal socket ports to external sapper agents.
			return nil, nil
		}
		return nil, err
	}
	if pol == nil || len(pol.ExternalTargets) == 0 {
		return nil, nil
	}

	var targets []string
	portSet := make(map[uint16]struct{})
	for _, t := range pol.ExternalTargets {
		targets = appendUniqueString(targets, t)
	}
	for _, p := range pol.IntendedPublicPorts {
		if p != 0 {
			portSet[p] = struct{}{}
		}
	}

	openFindings, err := e.store.ListFindings(ctx, string(protocol.FindingStatusOpen))
	if err != nil {
		return nil, err
	}
	for _, f := range openFindings {
		for _, allowedTarget := range targets {
			if strings.EqualFold(f.TargetHost, allowedTarget) && f.Port != 0 {
				portSet[f.Port] = struct{}{}
			}
		}
	}

	switch task.Action {
	case protocol.ActionApplyFirewallRule:
		if task.Parameters.ApplyFirewallRule != nil &&
			task.Parameters.ApplyFirewallRule.Direction == protocol.FirewallDirectionInbound &&
			task.Parameters.ApplyFirewallRule.Port != 0 {
			portSet[task.Parameters.ApplyFirewallRule.Port] = struct{}{}
		}
	case protocol.ActionRevokeFirewallRule:
		// Never mark previously firewalled findings resolved when revoking a firewall rule;
		// probe the affected inbound port immediately so sapper can detect if exposure returned.
		if task.Parameters.RevokeFirewallRule != nil &&
			task.Parameters.RevokeFirewallRule.Direction == protocol.FirewallDirectionInbound &&
			task.Parameters.RevokeFirewallRule.Port != 0 {
			portSet[task.Parameters.RevokeFirewallRule.Port] = struct{}{}
		}
	case protocol.ActionManageService:
		// Service reload/restart/stop triggers an external verification audit across
		// policy-declared and currently open finding ports without leaking internal sockets
		// or prematurely resolving findings before external confirmation.
	case protocol.ActionK8sRolloutRestart, protocol.ActionK8sScaleWorkload, protocol.ActionK8sApplyNetworkPolicy:
		// Kubernetes workload restart/scale and NetworkPolicy isolation remediations resolve
		// internal K8s posture findings upon next starfort inventory push while triggering an
		// external sapper verification audit across policy-declared and open finding ports.
		if task.Action == protocol.ActionK8sApplyNetworkPolicy &&
			task.Parameters.K8sApplyNetworkPolicy != nil &&
			task.Parameters.K8sApplyNetworkPolicy.DenyIngress &&
			len(portSet) == 0 {
			portSet[80] = struct{}{}
			portSet[443] = struct{}{}
		}
	}

	if len(portSet) == 0 {
		portSet[443] = struct{}{}
	}

	ports := make([]uint16, 0, len(portSet))
	for p := range portSet {
		ports = append(ports, p)
	}
	slices.Sort(ports)
	if len(ports) > protocol.MaxPortsPerAuditJob {
		ports = ports[:protocol.MaxPortsPerAuditJob]
	}

	now := e.nowFn().UTC()
	var enqueued []protocol.PerimeterAuditJob
	for _, target := range targets {
		jobID, err := newVerificationJobID()
		if err != nil {
			return nil, err
		}
		job := protocol.PerimeterAuditJob{
			JobID:            jobID,
			TargetHost:       target,
			Ports:            slices.Clone(ports),
			CheckTLS:         true,
			CheckHTTPHeaders: true,
			CheckHTTPPaths:   true,
			CheckSSH:         true,
			CreatedAt:        now,
		}
		if err := e.store.EnqueuePerimeterJob(ctx, job, task.TaskID); err != nil {
			return nil, err
		}
		enqueued = append(enqueued, job)
	}
	return enqueued, nil
}

func unexpectedExposureID(target string, port uint16) string {
	return fmt.Sprintf("UNEXPECTED_EXPOSURE:%s:%d", strings.ToLower(target), port)
}

func exposedPathFindingID(target string, port uint16, path string) string {
	return fmt.Sprintf("UNEXPECTED_EXPOSURE:%s:%d:exposed_sensitive_path:%s", strings.ToLower(target), port, path)
}

func exposedPathSeverity(path string) protocol.FindingSeverity {
	clean := strings.TrimSpace(path)
	if clean == "/.env" || clean == "/.git/HEAD" || strings.HasPrefix(clean, "/.git/") {
		return protocol.SeverityCritical
	}
	return protocol.SeverityHigh
}

func postureDriftID(target string, port uint16, rule string) string {
	return fmt.Sprintf("POSTURE_DRIFT:%s:%d:%s", strings.ToLower(target), port, rule)
}

func k8sExposureFindingID(target string, port uint16, rule string) string {
	return fmt.Sprintf("UNEXPECTED_EXPOSURE:%s:%d:%s", strings.ToLower(target), port, rule)
}

func k8sExposedPortRule(port uint16, targetHost string) (string, string) {
	switch port {
	case 6443:
		return "k8s_api_exposed", fmt.Sprintf("Kubernetes API server externally exposed on %s:6443", targetHost)
	case 10250:
		return "k8s_kubelet_exposed", fmt.Sprintf("Kubernetes Kubelet API externally exposed on %s:10250", targetHost)
	default:
		return "", ""
	}
}

func k8sHostSuffix(hc *hostContext, agentID, hostname string) string {
	if hc == nil {
		return ""
	}
	if hc.inventory != nil && hc.inventory.Kubernetes != nil {
		return fmt.Sprintf(" (cluster %q, node %q, agent %s)", hc.inventory.Kubernetes.ClusterName, hc.inventory.Kubernetes.NodeName, nonEmpty(agentID, hc.inventory.AgentID))
	}
	if hostLabel := nonEmpty(hostname, agentID); hostLabel != "" {
		return fmt.Sprintf(" (mapped to %s)", hostLabel)
	}
	return ""
}

type k8sWorkloadGroup struct {
	key       string
	display   string
	namespace string
	pods      []string
	images    []string
}

func k8sPodWorkloadKey(pod protocol.K8sPodSummary) (string, string) {
	ns := strings.TrimSpace(pod.Namespace)
	kind := strings.TrimSpace(pod.WorkloadKind)
	wName := strings.TrimSpace(pod.WorkloadName)
	if kind != "" && wName != "" {
		return fmt.Sprintf("%s/%s/%s", strings.ToLower(ns), strings.ToLower(kind), strings.ToLower(wName)),
			fmt.Sprintf("%s %s/%s", kind, ns, wName)
	}
	name := strings.TrimSpace(pod.Name)
	return fmt.Sprintf("%s/pod/%s", strings.ToLower(ns), strings.ToLower(name)),
		fmt.Sprintf("Pod %s/%s", ns, name)
}

func k8sInventoryFindingID(agentID, rule, resourceKey string) string {
	return fmt.Sprintf("POSTURE_DRIFT:k8s:%s:%s:%s", strings.ToLower(agentID), rule, resourceKey)
}

func k8sTargetHost(inv protocol.HostInventory, pol *protocol.HostExposurePolicy) string {
	if pol != nil {
		for _, ext := range pol.ExternalTargets {
			if trimmed := strings.TrimSpace(ext); trimmed != "" {
				return trimmed
			}
		}
	}
	if inv.Hostname != "" {
		return inv.Hostname
	}
	if inv.Kubernetes != nil && inv.Kubernetes.NodeName != "" {
		return inv.Kubernetes.NodeName
	}
	return inv.AgentID
}

func (e *Engine) evaluateKubernetesInventory(
	ctx context.Context,
	inv protocol.HostInventory,
	pol *protocol.HostExposurePolicy,
	existingOpen []protocol.SecurityFinding,
	delta *CorrelationDelta,
) error {
	refTime := e.nowFn().UTC()
	targetHost := k8sTargetHost(inv, pol)
	activeIDs := make(map[string]struct{})

	if inv.Kubernetes != nil {
		k8s := inv.Kubernetes
		var privOrder []string
		privGroups := make(map[string]*k8sWorkloadGroup)
		var hostNetOrder []string
		hostNetGroups := make(map[string]*k8sWorkloadGroup)

		for _, pod := range k8s.Pods {
			wKey, wDisplay := k8sPodWorkloadKey(pod)

			if pod.Privileged {
				grp, exists := privGroups[wKey]
				if !exists {
					grp = &k8sWorkloadGroup{key: wKey, display: wDisplay, namespace: pod.Namespace}
					privGroups[wKey] = grp
					privOrder = append(privOrder, wKey)
				}
				grp.pods = appendUniqueString(grp.pods, pod.Name)
				if pod.Image != "" {
					grp.images = appendUniqueString(grp.images, pod.Image)
				}
			}

			if pod.HostNetwork && !isSkippedHostNetworkNamespace(pod.Namespace) {
				grp, exists := hostNetGroups[wKey]
				if !exists {
					grp = &k8sWorkloadGroup{key: wKey, display: wDisplay, namespace: pod.Namespace}
					hostNetGroups[wKey] = grp
					hostNetOrder = append(hostNetOrder, wKey)
				}
				grp.pods = appendUniqueString(grp.pods, pod.Name)
				if pod.Image != "" {
					grp.images = appendUniqueString(grp.images, pod.Image)
				}
			}
		}

		slices.Sort(privOrder)
		for _, wKey := range privOrder {
			grp := privGroups[wKey]
			findingID := k8sInventoryFindingID(inv.AgentID, "k8s_privileged_workload", grp.key)
			activeIDs[findingID] = struct{}{}

			imgNote := ""
			if len(grp.images) > 0 {
				imgNote = fmt.Sprintf(" (image: %s)", strings.Join(grp.images, ", "))
			}
			f := protocol.SecurityFinding{
				FindingID:   findingID,
				Category:    protocol.FindingPostureDrift,
				Rule:        "k8s_privileged_workload",
				Severity:    protocol.SeverityCritical,
				Status:      protocol.FindingStatusOpen,
				AgentID:     inv.AgentID,
				Hostname:    inv.Hostname,
				TargetHost:  targetHost,
				Port:        0,
				Title:       fmt.Sprintf("Privileged Kubernetes workload %s in cluster %s", grp.display, k8s.ClusterName),
				Description: fmt.Sprintf("%s on node %s (cluster %q) is running with securityContext.privileged=true%s; pod(s): %s.", grp.display, k8s.NodeName, k8s.ClusterName, imgNote, strings.Join(grp.pods, ", ")),
				FirstSeenAt: refTime,
				LastSeenAt:  refTime,
			}
			if err := e.recordOpen(ctx, f, delta); err != nil {
				return err
			}
		}

		slices.Sort(hostNetOrder)
		for _, wKey := range hostNetOrder {
			grp := hostNetGroups[wKey]
			findingID := k8sInventoryFindingID(inv.AgentID, "k8s_host_network_workload", grp.key)
			activeIDs[findingID] = struct{}{}

			imgNote := ""
			if len(grp.images) > 0 {
				imgNote = fmt.Sprintf(" (image: %s)", strings.Join(grp.images, ", "))
			}
			f := protocol.SecurityFinding{
				FindingID:   findingID,
				Category:    protocol.FindingPostureDrift,
				Rule:        "k8s_host_network_workload",
				Severity:    protocol.SeverityHigh,
				Status:      protocol.FindingStatusOpen,
				AgentID:     inv.AgentID,
				Hostname:    inv.Hostname,
				TargetHost:  targetHost,
				Port:        0,
				Title:       fmt.Sprintf("Host-networked Kubernetes workload %s in cluster %s", grp.display, k8s.ClusterName),
				Description: fmt.Sprintf("%s on node %s (cluster %q) shares the node network namespace (hostNetwork=true)%s; pod(s): %s.", grp.display, k8s.NodeName, k8s.ClusterName, imgNote, strings.Join(grp.pods, ", ")),
				FirstSeenAt: refTime,
				LastSeenAt:  refTime,
			}
			if err := e.recordOpen(ctx, f, delta); err != nil {
				return err
			}
		}

		for _, ing := range k8s.Ingresses {
			if ing.HasTLS {
				continue
			}
			ingKey := fmt.Sprintf("%s/%s", strings.ToLower(strings.TrimSpace(ing.Namespace)), strings.ToLower(strings.TrimSpace(ing.Name)))
			findingID := k8sInventoryFindingID(inv.AgentID, "k8s_ingress_no_tls", ingKey)
			activeIDs[findingID] = struct{}{}

			hostsDesc := "all matched hosts"
			if len(ing.Hosts) > 0 {
				hostsDesc = strings.Join(ing.Hosts, ", ")
			}
			f := protocol.SecurityFinding{
				FindingID:   findingID,
				Category:    protocol.FindingPostureDrift,
				Rule:        "k8s_ingress_no_tls",
				Severity:    protocol.SeverityHigh,
				Status:      protocol.FindingStatusOpen,
				AgentID:     inv.AgentID,
				Hostname:    inv.Hostname,
				TargetHost:  targetHost,
				Port:        0,
				Title:       fmt.Sprintf("Kubernetes Ingress %s/%s lacks TLS termination", ing.Namespace, ing.Name),
				Description: fmt.Sprintf("Ingress %s/%s in cluster %q serves HTTP traffic without TLS configuration (%s).", ing.Namespace, ing.Name, k8s.ClusterName, hostsDesc),
				FirstSeenAt: refTime,
				LastSeenAt:  refTime,
			}
			if err := e.recordOpen(ctx, f, delta); err != nil {
				return err
			}
		}
	}

	for _, of := range existingOpen {
		if of.AgentID == inv.AgentID && isK8sInventoryRule(of.Rule) {
			if _, stillActive := activeIDs[of.FindingID]; !stillActive {
				if err := e.recordResolve(ctx, of.FindingID, refTime, "", delta); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func appendUniqueString(slice []string, val string) []string {
	for _, existing := range slice {
		if strings.EqualFold(existing, val) {
			return slice
		}
	}
	return append(slice, val)
}

func nonEmpty(primary, fallback string) string {
	if primary != "" {
		return primary
	}
	return fallback
}

func newVerificationJobID() (string, error) {
	var b [6]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return "job-verify-" + hex.EncodeToString(b[:]), nil
}
