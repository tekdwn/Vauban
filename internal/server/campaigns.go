package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tekdwn/Vauban/internal/store"
	"github.com/tekdwn/Vauban/pkg/protocol"
)

type createCampaignRequest struct {
	CampaignID  string                       `json:"campaign_id,omitempty"`
	Name        string                       `json:"name"`
	Template    protocol.CampaignTemplate    `json:"template"`
	TargetHost  string                       `json:"target_host"`
	AgentID     string                       `json:"agent_id,omitempty"`
	Ports       []uint16                     `json:"ports,omitempty"`
	JobID       string                       `json:"job_id,omitempty"`
	Status      string                       `json:"status,omitempty"`
	Score       int                          `json:"score,omitempty"`
	Checks      []protocol.CampaignCheckItem `json:"checks,omitempty"`
	StartedAt   time.Time                    `json:"started_at,omitempty"`
	CompletedAt *time.Time                   `json:"completed_at,omitempty"`
}

func (cp *ControlPlane) handleAdminListCampaigns(w http.ResponseWriter, r *http.Request) {
	campaigns, err := cp.store.ListPurpleCampaigns(r.Context())
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to list purple campaigns")
		return
	}
	if campaigns == nil {
		campaigns = []protocol.PurpleCampaign{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"campaigns": campaigns})
}

func (cp *ControlPlane) handleAdminCreateCampaign(w http.ResponseWriter, r *http.Request) {
	var req createCampaignRequest
	if code, err := decodeJSON(w, r, &req); err != nil {
		writeJSONError(w, code, err.Error())
		return
	}

	name := strings.TrimSpace(req.Name)
	if name == "" || len(name) > 128 || hasASCIIControlChars(name) {
		writeJSONError(w, http.StatusBadRequest, "campaign name must be 1..128 printable characters")
		return
	}
	if !req.Template.IsValid() {
		writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("unsupported campaign template %q", req.Template))
		return
	}

	campaignID := strings.TrimSpace(req.CampaignID)
	if campaignID == "" {
		var err error
		campaignID, err = generatePrefixedID("camp-")
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, "failed to generate campaign_id")
			return
		}
	} else if !protocol.IsValidIdentifier(campaignID) {
		writeJSONError(w, http.StatusBadRequest, "invalid campaign_id")
		return
	}

	agentID := strings.TrimSpace(req.AgentID)
	if agentID != "" && !protocol.IsValidIdentifier(agentID) {
		writeJSONError(w, http.StatusBadRequest, "invalid agent_id")
		return
	}
	targetHost := strings.TrimSpace(req.TargetHost)

	resolvedAgentID, ports, err := cp.resolveCampaignTargetAndPorts(r.Context(), targetHost, agentID, req.Template, req.Ports)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to resolve campaign scope")
		return
	}

	now := cp.nowFn().UTC()
	jobID, err := generatePrefixedID("job-camp-")
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to generate campaign job_id")
		return
	}

	chkTLS, chkHeaders, chkPaths, chkSSH := campaignTemplateChecks(req.Template)
	job := protocol.PerimeterAuditJob{
		JobID:            jobID,
		TargetHost:       targetHost,
		Ports:            ports,
		CheckTLS:         chkTLS,
		CheckHTTPHeaders: chkHeaders,
		CheckHTTPPaths:   chkPaths,
		CheckSSH:         chkSSH,
		CreatedAt:        now,
	}
	if err := job.Validate(); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	camp := protocol.PurpleCampaign{
		CampaignID: campaignID,
		Name:       name,
		Template:   req.Template,
		TargetHost: targetHost,
		AgentID:    resolvedAgentID,
		Ports:      slices.Clone(ports),
		JobID:      job.JobID,
		Status:     "running",
		Score:      0,
		Checks:     []protocol.CampaignCheckItem{},
		StartedAt:  now,
	}

	if existing, err := cp.store.GetPurpleCampaign(r.Context(), camp.CampaignID); err == nil && existing != nil {
		writeJSONError(w, http.StatusConflict, "campaign_id already exists")
		return
	} else if err != nil && !errors.Is(err, store.ErrNotFound) {
		writeJSONError(w, http.StatusInternalServerError, "failed to check campaign")
		return
	}

	if err := cp.store.EnqueuePerimeterJob(r.Context(), job, ""); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to enqueue campaign perimeter job")
		return
	}
	if err := cp.store.InsertPurpleCampaign(r.Context(), camp); err != nil {
		if errors.Is(err, store.ErrDuplicateID) {
			writeJSONError(w, http.StatusConflict, err.Error())
			return
		}
		writeJSONError(w, http.StatusInternalServerError, "failed to create purple campaign")
		return
	}

	cp.publishEvent(protocol.ControlPlaneEvent{
		Type:       EventCampaignStarted,
		Timestamp:  now,
		AgentID:    camp.AgentID,
		TargetHost: camp.TargetHost,
		JobID:      camp.JobID,
		CampaignID: camp.CampaignID,
		Detail:     camp.Name,
	})
	writeJSON(w, http.StatusCreated, camp)
}

func (cp *ControlPlane) handleAdminCampaignReport(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if !protocol.IsValidIdentifier(id) {
		writeJSONError(w, http.StatusBadRequest, "invalid campaign_id")
		return
	}

	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	if format == "" {
		format = "json"
	}
	if format != "json" && format != "markdown" {
		writeJSONError(w, http.StatusBadRequest, "invalid format (expected 'markdown' or 'json')")
		return
	}

	camp, err := cp.store.GetPurpleCampaign(r.Context(), id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeJSONError(w, http.StatusNotFound, "purple campaign not found")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, "failed to load purple campaign")
		return
	}
	if camp.Ports == nil {
		camp.Ports = []uint16{}
	}
	if camp.Checks == nil {
		camp.Checks = []protocol.CampaignCheckItem{}
	}

	if format == "json" {
		writeJSON(w, http.StatusOK, camp)
		return
	}

	md := renderCampaignMarkdown(*camp)
	w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"vauban-campaign-%s.md\"", camp.CampaignID))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(md))
}

func campaignTemplateChecks(tmpl protocol.CampaignTemplate) (checkTLS, checkHeaders, checkPaths, checkSSH bool) {
	switch tmpl {
	case protocol.CampaignPerimeterExposureDrill:
		return false, false, false, false
	case protocol.CampaignTLSHardening:
		return true, true, true, false
	case protocol.CampaignSSHBastionAudit:
		return false, false, false, true
	case protocol.CampaignFullPurpleBaseline:
		return true, true, true, true
	default:
		return false, false, false, false
	}
}

func (cp *ControlPlane) resolveCampaignTargetAndPorts(
	ctx context.Context,
	targetHost string,
	agentID string,
	tmpl protocol.CampaignTemplate,
	requestedPorts []uint16,
) (string, []uint16, error) {
	policies, err := cp.store.ListHostPolicies(ctx)
	if err != nil {
		return "", nil, err
	}

	var matchedPolicy *protocol.HostExposurePolicy
	for i := range policies {
		pol := policies[i]
		if agentID != "" && pol.AgentID == agentID {
			matchedPolicy = &pol
			break
		}
		for _, ext := range pol.ExternalTargets {
			if strings.EqualFold(strings.TrimSpace(ext), targetHost) {
				matchedPolicy = &pol
				break
			}
		}
		if matchedPolicy != nil {
			break
		}
	}

	if agentID == "" && matchedPolicy != nil {
		agentID = matchedPolicy.AgentID
	}

	if len(requestedPorts) > 0 {
		return agentID, slices.Clone(requestedPorts), nil
	}

	portSet := make(map[uint16]struct{})
	if matchedPolicy != nil {
		for _, p := range matchedPolicy.IntendedPublicPorts {
			if p != 0 {
				portSet[p] = struct{}{}
			}
		}
	}
	if agentID != "" {
		if inv, err := cp.store.GetHostInventory(ctx, agentID); err == nil && inv != nil {
			for _, sock := range inv.ListeningSockets {
				if sock.Protocol != protocol.ProtocolTCP || sock.Port == 0 {
					continue
				}
				if addr, pErr := netip.ParseAddr(sock.LocalAddress); pErr == nil && addr.IsLoopback() {
					continue
				}
				portSet[sock.Port] = struct{}{}
			}
		}
	}

	switch tmpl {
	case protocol.CampaignSSHBastionAudit:
		if _, has22 := portSet[22]; !has22 {
			if _, has2222 := portSet[2222]; !has2222 {
				portSet[22] = struct{}{}
			}
		}
	case protocol.CampaignTLSHardening:
		if len(portSet) == 0 {
			portSet[80] = struct{}{}
			portSet[443] = struct{}{}
		}
	}

	if len(portSet) == 0 {
		portSet[22] = struct{}{}
		portSet[80] = struct{}{}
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
	return agentID, ports, nil
}

func (cp *ControlPlane) evaluateRunningCampaignsForReport(
	ctx context.Context,
	rep protocol.PerimeterAuditReport,
	openFindings []protocol.SecurityFinding,
	now time.Time,
) error {
	running, err := cp.store.FindRunningCampaignsByJobID(ctx, rep.JobID)
	if err != nil || len(running) == 0 {
		return err
	}

	policies, err := cp.store.ListHostPolicies(ctx)
	if err != nil {
		return err
	}

	for _, camp := range running {
		var pol *protocol.HostExposurePolicy
		resolvedAgentID := camp.AgentID
		for i := range policies {
			p := policies[i]
			if resolvedAgentID != "" && p.AgentID == resolvedAgentID {
				pol = &p
				break
			}
			for _, ext := range p.ExternalTargets {
				if strings.EqualFold(strings.TrimSpace(ext), camp.TargetHost) {
					pol = &p
					if resolvedAgentID == "" {
						resolvedAgentID = p.AgentID
					}
					break
				}
			}
			if pol != nil {
				break
			}
		}

		var inv *protocol.HostInventory
		if resolvedAgentID != "" {
			if loaded, gErr := cp.store.GetHostInventory(ctx, resolvedAgentID); gErr == nil {
				inv = loaded
			}
		}

		checks := buildCampaignScorecard(camp, rep, pol, inv, openFindings)
		passed := 0
		for _, chk := range checks {
			if chk.Passed {
				passed++
			}
		}
		score := 0
		if len(checks) > 0 {
			score = (passed * 100) / len(checks)
		}

		completedAt := now
		camp.AgentID = resolvedAgentID
		camp.Checks = checks
		camp.Score = score
		camp.Status = "completed"
		camp.CompletedAt = &completedAt

		if err := cp.store.UpdatePurpleCampaign(ctx, camp); err != nil {
			return err
		}

		cp.publishEvent(protocol.ControlPlaneEvent{
			Type:       EventCampaignCompleted,
			Timestamp:  now,
			AgentID:    camp.AgentID,
			TargetHost: camp.TargetHost,
			JobID:      camp.JobID,
			CampaignID: camp.CampaignID,
			Detail:     fmt.Sprintf("score=%d", camp.Score),
		})
		cp.dispatchCampaignWebhook(camp, now)
	}
	return nil
}

func buildCampaignScorecard(
	camp protocol.PurpleCampaign,
	rep protocol.PerimeterAuditReport,
	pol *protocol.HostExposurePolicy,
	inv *protocol.HostInventory,
	openFindings []protocol.SecurityFinding,
) []protocol.CampaignCheckItem {
	var targetFindings []protocol.SecurityFinding
	rulesOpen := make(map[string][]protocol.SecurityFinding)
	for _, f := range openFindings {
		if strings.EqualFold(f.TargetHost, camp.TargetHost) {
			targetFindings = append(targetFindings, f)
			rulesOpen[f.Rule] = append(rulesOpen[f.Rule], f)
		}
	}

	checkUnexpectedPorts := func() protocol.CampaignCheckItem {
		var exposed []protocol.SecurityFinding
		exposed = append(exposed, rulesOpen["unintended_public_port"]...)
		exposed = append(exposed, rulesOpen["k8s_api_exposed"]...)
		exposed = append(exposed, rulesOpen["k8s_kubelet_exposed"]...)
		if len(exposed) == 0 {
			return protocol.CampaignCheckItem{
				ID:       "red-unexpected-ports",
				Team:     "red",
				Name:     "No unintended public TCP ports reachable",
				Passed:   true,
				Severity: string(protocol.SeverityHigh),
				Detail:   "All reachable TCP ports match declared intended_public policy.",
			}
		}
		ports := make([]string, 0, len(exposed))
		for _, f := range exposed {
			ports = append(ports, strconv.Itoa(int(f.Port)))
		}
		return protocol.CampaignCheckItem{
			ID:       "red-unexpected-ports",
			Team:     "red",
			Name:     "No unintended public TCP ports reachable",
			Passed:   false,
			Severity: string(protocol.SeverityHigh),
			Detail:   fmt.Sprintf("Unintended external reachability detected on port(s): %s.", strings.Join(ports, ", ")),
		}
	}

	checkOwnership := func() protocol.CampaignCheckItem {
		return protocol.CampaignCheckItem{
			ID:       "red-scope-ownership",
			Team:     "red",
			Name:     "Target scope & ownership verified",
			Passed:   rep.OwnershipVerified,
			Severity: string(protocol.SeverityLow),
			Detail:   ternaryDetail(rep.OwnershipVerified, "Perimeter auditor verified target ownership guard.", "Target audited via IP/unverified ownership."),
		}
	}

	checkTLS := func() protocol.CampaignCheckItem {
		tlsIssues := len(rulesOpen["tls_protocol"]) + len(rulesOpen["tls_cert_expiry"])
		if tlsIssues == 0 {
			return protocol.CampaignCheckItem{
				ID:       "red-tls-posture",
				Team:     "red",
				Name:     "TLS 1.2+/1.3 negotiation & valid certificate chain",
				Passed:   true,
				Severity: string(protocol.SeverityHigh),
				Detail:   fmt.Sprintf("Evaluated %d TLS endpoint(s) with zero protocol or expiry findings.", len(rep.TLSFindings)),
			}
		}
		return protocol.CampaignCheckItem{
			ID:       "red-tls-posture",
			Team:     "red",
			Name:     "TLS 1.2+/1.3 negotiation & valid certificate chain",
			Passed:   false,
			Severity: string(protocol.SeverityHigh),
			Detail:   fmt.Sprintf("%d TLS posture/expiry finding(s) open on %s.", tlsIssues, camp.TargetHost),
		}
	}

	checkHTTP := func() protocol.CampaignCheckItem {
		httpIssues := len(rulesOpen["http_security_headers"]) + len(rulesOpen["cors_misconfig"]) + len(rulesOpen["insecure_cookie"])
		if httpIssues == 0 {
			return protocol.CampaignCheckItem{
				ID:       "red-http-hardening",
				Team:     "red",
				Name:     "HTTP security headers, CORS & cookie attributes",
				Passed:   true,
				Severity: string(protocol.SeverityMedium),
				Detail:   "Baseline HTTP headers, CORS policy, and cookie flags passed.",
			}
		}
		return protocol.CampaignCheckItem{
			ID:       "red-http-hardening",
			Team:     "red",
			Name:     "HTTP security headers, CORS & cookie attributes",
			Passed:   false,
			Severity: string(protocol.SeverityMedium),
			Detail:   fmt.Sprintf("%d HTTP header/CORS/cookie drift finding(s) open on %s.", httpIssues, camp.TargetHost),
		}
	}

	checkSensitivePaths := func() protocol.CampaignCheckItem {
		pathFindings := rulesOpen["exposed_sensitive_path"]
		if len(pathFindings) == 0 {
			return protocol.CampaignCheckItem{
				ID:       "red-sensitive-paths",
				Team:     "red",
				Name:     "No sensitive HTTP paths exposed",
				Passed:   true,
				Severity: string(protocol.SeverityCritical),
				Detail:   "No exposed /.env, /.git/HEAD, /metrics, /swagger.json, or /actuator/health paths detected.",
			}
		}
		return protocol.CampaignCheckItem{
			ID:       "red-sensitive-paths",
			Team:     "red",
			Name:     "No sensitive HTTP paths exposed",
			Passed:   false,
			Severity: string(protocol.SeverityCritical),
			Detail:   fmt.Sprintf("%d exposed sensitive HTTP path finding(s) detected.", len(pathFindings)),
		}
	}

	checkSSHSurface := func() protocol.CampaignCheckItem {
		sshCorr := len(rulesOpen["ssh_root_login_exposed"]) + len(rulesOpen["ssh_password_auth_exposed"])
		legacyBanner := false
		for _, sf := range rep.SSHFindings {
			if sf.ProtocolVersion != "" && !strings.HasPrefix(sf.ProtocolVersion, "2.") && sf.ProtocolVersion != "2.0" {
				legacyBanner = true
			}
		}
		passed := sshCorr == 0 && !legacyBanner
		detail := "External SSH surface free of legacy protocol banners and exposed root/password auth."
		if !passed {
			detail = fmt.Sprintf("SSH exposure risk detected (%d correlated SSH auth finding(s), legacy_protocol=%v).", sshCorr, legacyBanner)
		}
		return protocol.CampaignCheckItem{
			ID:       "red-ssh-surface",
			Team:     "red",
			Name:     "SSH external surface & protocol hygiene",
			Passed:   passed,
			Severity: string(protocol.SeverityCritical),
			Detail:   detail,
		}
	}

	checkBlueTelemetry := func() protocol.CampaignCheckItem {
		linked := pol != nil && inv != nil
		detail := "Host exposure policy and starfort inventory linked for inside-out correlation."
		if !linked {
			detail = "Missing linked HostExposurePolicy or starfort HostInventory for target."
		}
		return protocol.CampaignCheckItem{
			ID:       "blue-telemetry-linked",
			Team:     "blue",
			Name:     "Internal host inventory & exposure policy linked",
			Passed:   linked,
			Severity: string(protocol.SeverityMedium),
			Detail:   detail,
		}
	}

	checkBlueFirewall := func() protocol.CampaignCheckItem {
		active := inv != nil && inv.Hardening != nil && inv.Hardening.FirewallActive
		detail := "No active host firewall reported by starfort."
		if active {
			backend := inv.Hardening.FirewallBackendDetected
			if backend == "" {
				backend = "detected"
			}
			detail = fmt.Sprintf("Host firewall active (%s).", backend)
		}
		return protocol.CampaignCheckItem{
			ID:       "blue-firewall-active",
			Team:     "blue",
			Name:     "Local host firewall active",
			Passed:   active,
			Severity: string(protocol.SeverityHigh),
			Detail:   detail,
		}
	}

	checkBlueSSHHardening := func() protocol.CampaignCheckItem {
		var ok bool
		detail := "starfort SSH hardening telemetry unavailable."
		if inv != nil && inv.Hardening != nil && inv.Hardening.SSHConfig != nil {
			cfg := inv.Hardening.SSHConfig
			rootOK := !strings.EqualFold(strings.TrimSpace(cfg.PermitRootLogin), "yes")
			pwOK := !strings.EqualFold(strings.TrimSpace(cfg.PasswordAuthentication), "yes")
			ok = rootOK && pwOK
			detail = fmt.Sprintf("sshd PermitRootLogin=%q, PasswordAuthentication=%q.", cfg.PermitRootLogin, cfg.PasswordAuthentication)
		}
		return protocol.CampaignCheckItem{
			ID:       "blue-ssh-hardening",
			Team:     "blue",
			Name:     "sshd root login & password authentication disabled",
			Passed:   ok,
			Severity: string(protocol.SeverityCritical),
			Detail:   detail,
		}
	}

	checkBluePatches := func() protocol.CampaignCheckItem {
		ok := inv != nil && inv.Hardening != nil && inv.Hardening.PendingSecurityUpdates == 0
		detail := "starfort patch posture telemetry unavailable."
		if inv != nil && inv.Hardening != nil {
			detail = fmt.Sprintf("%d pending security update(s) reported.", inv.Hardening.PendingSecurityUpdates)
		}
		return protocol.CampaignCheckItem{
			ID:       "blue-patch-hygiene",
			Team:     "blue",
			Name:     "Zero pending OS security updates",
			Passed:   ok,
			Severity: string(protocol.SeverityMedium),
			Detail:   detail,
		}
	}

	checkBlueSUID := func() protocol.CampaignCheckItem {
		ok := inv != nil && inv.Hardening != nil && inv.Hardening.UnexpectedSUIDCount == 0
		detail := "starfort SUID audit telemetry unavailable."
		if inv != nil && inv.Hardening != nil {
			detail = fmt.Sprintf("%d unexpected SUID binary/binaries reported.", inv.Hardening.UnexpectedSUIDCount)
		}
		return protocol.CampaignCheckItem{
			ID:       "blue-suid-hygiene",
			Team:     "blue",
			Name:     "Zero unexpected SUID binaries",
			Passed:   ok,
			Severity: string(protocol.SeverityMedium),
			Detail:   detail,
		}
	}

	_ = targetFindings

	switch camp.Template {
	case protocol.CampaignPerimeterExposureDrill:
		// 4 checks -> exact integer score increments of 25
		return []protocol.CampaignCheckItem{
			checkUnexpectedPorts(),
			checkOwnership(),
			checkBlueTelemetry(),
			checkBlueFirewall(),
		}
	case protocol.CampaignTLSHardening:
		// 5 checks -> exact integer score increments of 20
		return []protocol.CampaignCheckItem{
			checkTLS(),
			checkHTTP(),
			checkSensitivePaths(),
			checkBlueTelemetry(),
			checkBlueFirewall(),
		}
	case protocol.CampaignSSHBastionAudit:
		// 4 checks -> exact integer score increments of 25
		return []protocol.CampaignCheckItem{
			checkUnexpectedPorts(),
			checkSSHSurface(),
			checkBlueFirewall(),
			checkBlueSSHHardening(),
		}
	case protocol.CampaignFullPurpleBaseline:
		// 10 checks -> exact integer score increments of 10
		return []protocol.CampaignCheckItem{
			checkUnexpectedPorts(),
			checkTLS(),
			checkHTTP(),
			checkSensitivePaths(),
			checkSSHSurface(),
			checkBlueTelemetry(),
			checkBlueFirewall(),
			checkBlueSSHHardening(),
			checkBluePatches(),
			checkBlueSUID(),
		}
	default:
		return []protocol.CampaignCheckItem{
			checkUnexpectedPorts(),
			checkBlueTelemetry(),
		}
	}
}

func renderCampaignMarkdown(camp protocol.PurpleCampaign) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Vauban Purple Team Campaign Report: %s\n\n", camp.Name)
	fmt.Fprintf(&b, "- **Campaign ID**: `%s`\n", camp.CampaignID)
	fmt.Fprintf(&b, "- **Template**: `%s`\n", camp.Template)
	fmt.Fprintf(&b, "- **Target Host**: `%s`\n", camp.TargetHost)
	if camp.AgentID != "" {
		fmt.Fprintf(&b, "- **Linked Internal Agent**: `%s`\n", camp.AgentID)
	}
	if camp.JobID != "" {
		fmt.Fprintf(&b, "- **Audit Job ID**: `%s`\n", camp.JobID)
	}
	if len(camp.Ports) > 0 {
		pStrs := make([]string, 0, len(camp.Ports))
		for _, p := range camp.Ports {
			pStrs = append(pStrs, strconv.Itoa(int(p)))
		}
		fmt.Fprintf(&b, "- **Scoped TCP Ports**: `%s`\n", strings.Join(pStrs, ", "))
	}
	fmt.Fprintf(&b, "- **Status**: `%s`\n", camp.Status)
	fmt.Fprintf(&b, "- **Score**: **%d / 100**\n", camp.Score)
	fmt.Fprintf(&b, "- **Started At**: `%s`\n", camp.StartedAt.UTC().Format(time.RFC3339))
	if camp.CompletedAt != nil && !camp.CompletedAt.IsZero() {
		fmt.Fprintf(&b, "- **Completed At**: `%s`\n", camp.CompletedAt.UTC().Format(time.RFC3339))
	}

	passed := 0
	for _, chk := range camp.Checks {
		if chk.Passed {
			passed++
		}
	}

	fmt.Fprintf(&b, "\n## Scorecard (%d/%d checks passed)\n\n", passed, len(camp.Checks))
	b.WriteString("| ID | Team | Check | Result | Severity | Detail |\n")
	b.WriteString("| --- | --- | --- | --- | --- | --- |\n")
	for _, chk := range camp.Checks {
		verdict := "FAIL"
		if chk.Passed {
			verdict = "PASS"
		}
		detail := strings.ReplaceAll(chk.Detail, "|", "\\|")
		detail = strings.ReplaceAll(detail, "\n", " ")
		fmt.Fprintf(&b, "| `%s` | %s | %s | **%s** | %s | %s |\n",
			chk.ID, strings.ToUpper(chk.Team), chk.Name, verdict, chk.Severity, detail)
	}
	return b.String()
}

func ternaryDetail(cond bool, yes, no string) string {
	if cond {
		return yes
	}
	return no
}

func hasASCIIControlChars(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}
