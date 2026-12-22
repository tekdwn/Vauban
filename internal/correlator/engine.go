// Package correlator implements Vauban's inside-out security correlation engine,
// cross-referencing internal starfort HostInventory snapshots and exposure policies
// against external sapper PerimeterAuditReport observations.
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

// CorrelateAll evaluates all latest HostInventory snapshots, HostExposurePolicies,
// and latest PerimeterAuditReports to upsert active findings and resolve fixed ones.
func (e *Engine) CorrelateAll(ctx context.Context) ([]protocol.SecurityFinding, error) {
	inventories, err := e.store.ListHostInventories(ctx)
	if err != nil {
		return nil, fmt.Errorf("correlator: list inventories: %w", err)
	}
	policies, err := e.store.ListHostPolicies(ctx)
	if err != nil {
		return nil, fmt.Errorf("correlator: list policies: %w", err)
	}
	reports, err := e.store.ListLatestPerimeterReports(ctx)
	if err != nil {
		return nil, fmt.Errorf("correlator: list perimeter reports: %w", err)
	}

	hostsByAgent := make(map[string]*hostContext)
	for i := range inventories {
		inv := inventories[i]
		hostsByAgent[inv.AgentID] = &hostContext{inventory: &inv}
	}
	for i := range policies {
		pol := policies[i]
		hc, ok := hostsByAgent[pol.AgentID]
		if !ok {
			hc = &hostContext{}
			hostsByAgent[pol.AgentID] = hc
		}
		hc.policy = &pol
	}

	for _, rep := range reports {
		hc := matchHostForTarget(rep.TargetHost, hostsByAgent)
		if err := e.evaluateReport(ctx, rep, hc); err != nil {
			return nil, err
		}
	}

	return e.store.ListFindings(ctx, string(protocol.FindingStatusOpen))
}

func matchHostForTarget(targetHost string, hosts map[string]*hostContext) *hostContext {
	normTarget := strings.ToLower(strings.TrimSpace(targetHost))

	// 1. Explicit policy ExternalTargets mapping takes precedence.
	for _, hc := range hosts {
		if hc.policy == nil {
			continue
		}
		for _, ext := range hc.policy.ExternalTargets {
			if strings.ToLower(strings.TrimSpace(ext)) == normTarget {
				return hc
			}
		}
	}

	// 2. Direct hostname or bound non-loopback IP match in HostInventory.
	for _, hc := range hosts {
		if hc.inventory == nil {
			continue
		}
		if strings.ToLower(hc.inventory.Hostname) == normTarget {
			return hc
		}
		for _, sock := range hc.inventory.ListeningSockets {
			if strings.ToLower(sock.LocalAddress) == normTarget {
				return hc
			}
		}
	}
	return nil
}

func (e *Engine) evaluateReport(ctx context.Context, rep protocol.PerimeterAuditReport, hc *hostContext) error {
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
			agentID = hc.inventory.AgentID
			hostname = hc.inventory.Hostname
			for _, sock := range hc.inventory.ListeningSockets {
				if sock.Protocol == protocol.ProtocolTCP {
					listeningTCP[sock.Port] = sock
				}
			}
		}
	}

	refTime := rep.AuditedAt
	if refTime.IsZero() {
		refTime = e.nowFn().UTC()
	}

	// 1. Unexpected Exposure checks: cross-reference internal listening sockets & policy
	// with external sapper port reachability.
	for _, pr := range rep.PortResults {
		findingID := unexpectedExposureID(rep.TargetHost, pr.Port)
		sock, isListeningOnHost := listeningTCP[pr.Port]

		if pr.Reachable && !intendedPublic[pr.Port] && (isListeningOnHost || hc != nil) {
			// When HostInventory is present, require the port to actually be listening on the host
			// (inside-out confirmation); if only policy is registered without inventory yet, still flag.
			if hc != nil && hc.inventory != nil && !isListeningOnHost {
				if err := e.store.ResolveFinding(ctx, findingID, refTime, rep.JobID); err != nil {
					return err
				}
				continue
			}

			procDesc := "unknown process"
			if isListeningOnHost && sock.ProcessName != "" {
				procDesc = fmt.Sprintf("process %q", sock.ProcessName)
			}
			f := protocol.SecurityFinding{
				FindingID:    findingID,
				Category:     protocol.FindingUnexpectedExposure,
				Rule:         "unintended_public_port",
				Severity:     protocol.SeverityHigh,
				Status:       protocol.FindingStatusOpen,
				AgentID:      agentID,
				Hostname:     hostname,
				TargetHost:   rep.TargetHost,
				Port:         pr.Port,
				Title:        fmt.Sprintf("Unexpected external exposure on TCP port %d", pr.Port),
				Description:  fmt.Sprintf("Port %d (%s) on %s is externally reachable via %s but is not marked intended_public in policy.", pr.Port, procDesc, nonEmpty(hostname, rep.TargetHost), rep.TargetHost),
				FirstSeenAt:  refTime,
				LastSeenAt:   refTime,
				LastReportID: rep.JobID,
			}
			if err := e.store.UpsertFinding(ctx, f); err != nil {
				return err
			}
		} else {
			// Port is either unreachable externally or explicitly marked intended_public.
			if err := e.store.ResolveFinding(ctx, findingID, refTime, rep.JobID); err != nil {
				return err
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
			if err := e.store.UpsertFinding(ctx, f); err != nil {
				return err
			}
		} else {
			if err := e.store.ResolveFinding(ctx, protoFindingID, refTime, rep.JobID); err != nil {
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
			if err := e.store.UpsertFinding(ctx, f); err != nil {
				return err
			}
		} else {
			if err := e.store.ResolveFinding(ctx, expiryFindingID, refTime, rep.JobID); err != nil {
				return err
			}
		}
	}

	// 3. Posture Drift: Baseline HTTP security headers (HSTS, CSP, X-Frame-Options, X-Content-Type-Options).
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
			if err := e.store.UpsertFinding(ctx, f); err != nil {
				return err
			}
		} else {
			if err := e.store.ResolveFinding(ctx, hdrFindingID, refTime, rep.JobID); err != nil {
				return err
			}
		}
	}

	return nil
}

// OnRemediationCompleted automatically enqueues targeted verification PerimeterAuditJobs
// for sapper whenever a starfort agent successfully completes a SignedRemediationTask.
func (e *Engine) OnRemediationCompleted(
	ctx context.Context,
	task protocol.SignedRemediationTask,
	res protocol.RemediationTaskResult,
) ([]protocol.PerimeterAuditJob, error) {
	if res.Status != protocol.TaskStatusSucceeded {
		return nil, nil
	}

	var targets []string
	portSet := make(map[uint16]struct{})

	// 1. Collect explicit target mappings and intended public ports from host policy.
	pol, err := e.store.GetHostPolicy(ctx, task.TargetAgentID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return nil, err
	}
	if pol != nil {
		for _, t := range pol.ExternalTargets {
			targets = appendUniqueString(targets, t)
		}
		for _, p := range pol.IntendedPublicPorts {
			portSet[p] = struct{}{}
		}
	}

	// 2. Include targets and affected ports from currently open findings for this agent.
	openFindings, err := e.store.ListFindings(ctx, string(protocol.FindingStatusOpen))
	if err != nil {
		return nil, err
	}
	for _, f := range openFindings {
		if f.AgentID == task.TargetAgentID || slices.Contains(targets, f.TargetHost) {
			if f.TargetHost != "" {
				targets = appendUniqueString(targets, f.TargetHost)
			}
			if f.Port != 0 {
				portSet[f.Port] = struct{}{}
			}
		}
	}

	// 3. Fall back to HostInventory hostname and listening TCP ports if no explicit external target exists.
	inv, err := e.store.GetHostInventory(ctx, task.TargetAgentID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return nil, err
	}
	if inv != nil {
		if len(targets) == 0 && inv.Hostname != "" {
			targets = appendUniqueString(targets, inv.Hostname)
		}
		if len(portSet) == 0 {
			for _, sock := range inv.ListeningSockets {
				if sock.Protocol == protocol.ProtocolTCP && sock.Port != 0 {
					portSet[sock.Port] = struct{}{}
				}
			}
		}
	}

	// 4. Always include the specific firewall rule port when remediating via ACTION_APPLY_FIREWALL_RULE.
	if task.Action == protocol.ActionApplyFirewallRule && task.Parameters.ApplyFirewallRule != nil {
		portSet[task.Parameters.ApplyFirewallRule.Port] = struct{}{}
	}

	if len(targets) == 0 {
		return nil, nil
	}
	if len(portSet) == 0 {
		portSet[443] = struct{}{}
	}

	ports := make([]uint16, 0, len(portSet))
	for p := range portSet {
		ports = append(ports, p)
	}
	slices.Sort(ports)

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

func postureDriftID(target string, port uint16, rule string) string {
	return fmt.Sprintf("POSTURE_DRIFT:%s:%d:%s", strings.ToLower(target), port, rule)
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
