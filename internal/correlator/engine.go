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

// CorrelateAll evaluates latest HostInventory snapshots, admin HostExposurePolicies,
// and latest server-ordered PerimeterAuditReports to upsert active findings and resolve fixed ones.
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

	for _, rep := range reports {
		hc := targetIndex[strings.ToLower(strings.TrimSpace(rep.TargetHost))]
		if err := e.evaluateReport(ctx, rep, hc); err != nil {
			return nil, err
		}
	}

	return e.store.ListFindings(ctx, string(protocol.FindingStatusOpen))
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
	for _, pr := range rep.PortResults {
		findingID := unexpectedExposureID(rep.TargetHost, pr.Port)

		if pr.Reachable && !intendedPublic[pr.Port] {
			sock, isListeningOnHost := listeningTCP[pr.Port]
			var detail string
			switch {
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
				Rule:         "unintended_public_port",
				Severity:     protocol.SeverityHigh,
				Status:       protocol.FindingStatusOpen,
				AgentID:      agentID,
				Hostname:     hostname,
				TargetHost:   rep.TargetHost,
				Port:         pr.Port,
				Title:        fmt.Sprintf("Unexpected external exposure on TCP port %d", pr.Port),
				Description:  detail,
				FirstSeenAt:  refTime,
				LastSeenAt:   refTime,
				LastReportID: rep.JobID,
			}
			if err := e.store.UpsertFinding(ctx, f); err != nil {
				return err
			}
		} else {
			if err := e.store.ResolveFinding(ctx, findingID, refTime, rep.JobID); err != nil {
				return err
			}
		}

		// When a port is confirmed externally unreachable (e.g., blocked by firewall remediation),
		// sapper cannot and does not emit TLSFindings/HTTPFindings for it; resolve any prior
		// external posture drift findings recorded while that port was exposed.
		if !pr.Reachable {
			for _, rule := range []string{"tls_protocol", "tls_cert_expiry", "http_security_headers"} {
				if err := e.store.ResolveFinding(ctx, postureDriftID(rep.TargetHost, pr.Port, rule), refTime, rep.JobID); err != nil {
					return err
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

	if task.Action == protocol.ActionApplyFirewallRule &&
		task.Parameters.ApplyFirewallRule != nil &&
		task.Parameters.ApplyFirewallRule.Direction == protocol.FirewallDirectionInbound &&
		task.Parameters.ApplyFirewallRule.Port != 0 {
		portSet[task.Parameters.ApplyFirewallRule.Port] = struct{}{}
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
