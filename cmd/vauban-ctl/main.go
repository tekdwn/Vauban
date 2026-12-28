// Command vauban-ctl is the offline/workstation administrative CLI for Vauban.
// It keeps the administrator Ed25519 private signing key completely off vauban-server
// (Invariant 3), enforces strict terminal/shell output sanitization against server
// responses, and supports offline key generation, task signing, certificate revocation,
// and per-domain DNS TXT token derivation.
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/tekdwn/Vauban/internal/sapper/guard"
	"github.com/tekdwn/Vauban/internal/server"
	"github.com/tekdwn/Vauban/internal/store"
	"github.com/tekdwn/Vauban/pkg/crypto"
	"github.com/tekdwn/Vauban/pkg/protocol"
)

const defaultAdminURL = "http://127.0.0.1:9444"

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintf(os.Stderr, "vauban-ctl error: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		printUsage(stderr)
		return errors.New("missing subcommand (expected keygen, dns-token, findings, tasks, inspect, sign, submit, or revoke)")
	}

	switch args[0] {
	case "keygen":
		return runKeygen(args[1:], stdout, stderr)
	case "dns-token":
		return runDNSToken(args[1:], stdout, stderr)
	case "findings":
		return runFindings(args[1:], stdout, stderr)
	case "tasks":
		return runTasks(args[1:], stdout, stderr)
	case "inspect":
		return runInspect(args[1:], stdout, stderr)
	case "sign":
		return runSign(args[1:], stdout, stderr)
	case "submit":
		return runSubmit(args[1:], stdout, stderr)
	case "revoke":
		return runRevoke(args[1:], stdout, stderr)
	case "-h", "--help", "help":
		printUsage(stdout)
		return nil
	default:
		printUsage(stderr)
		return fmt.Errorf("unknown subcommand %q", args[0])
	}
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, `Usage:
  vauban-ctl keygen    -pub admin_ed25519.pub -key admin_ed25519.key [-force]
  vauban-ctl dns-token -secret-file ownership.secret -domain edge.example.com
  vauban-ctl findings  [-server https://127.0.0.1:9444] [-token-file ...] [-ca-cert ...] [-status open] [-json]
  vauban-ctl tasks     [-server https://127.0.0.1:9444] [-token-file ...] [-ca-cert ...] [-id <task-id>] [-json]
  vauban-ctl inspect   -file <task.json> [-pub admin_ed25519.pub]
  vauban-ctl sign      -key <admin_ed25519.key> -agent <agent-id> -action <action> [action flags] [-out signed.json] [-submit]
                       Host actions: ACTION_RELOAD_SERVICE, ACTION_MANAGE_SERVICE, ACTION_UPDATE_PACKAGE,
                                     ACTION_APPLY_FIREWALL_RULE, ACTION_REVOKE_FIREWALL_RULE
                       K8s actions:  ACTION_K8S_ROLLOUT_RESTART (-ns -kind -name)
                                     ACTION_K8S_SCALE_WORKLOAD (-ns -kind -name -replicas)
                                     ACTION_K8S_APPLY_NETWORK_POLICY (-ns -policy -selector-key -selector-val [-deny-ingress] [-deny-egress])
  vauban-ctl submit    -file <signed-task.json> [-pub admin_ed25519.pub] [-server ...] [-token-file ...] [-ca-cert ...]
  vauban-ctl revoke    -serial <cert-serial-hex> [-reason "compromised host"] [-server ...] [-token-file ...] [-ca-cert ...]`)
}

// FindingRecommendation pairs an open SecurityFinding with a validated offline signing command.
type FindingRecommendation struct {
	Finding            protocol.SecurityFinding `json:"finding"`
	RecommendedAction  string                   `json:"recommended_action"`
	SuggestedSignFlags string                   `json:"suggested_sign_command,omitempty"`
}

func runKeygen(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("vauban-ctl keygen", flag.ContinueOnError)
	fs.SetOutput(stderr)

	pubOut := fs.String("pub", "admin_ed25519.pub", "Output path for Ed25519 public key PEM (distribute to starfort & vauban-server)")
	keyOut := fs.String("key", "admin_ed25519.key", "Output path for offline Ed25519 private signing key PEM (keep strictly on workstation)")
	force := fs.Bool("force", false, "Overwrite existing Ed25519 key files")

	if err := fs.Parse(args); err != nil {
		return err
	}
	pub, priv, err := crypto.GenerateEd25519KeyPair()
	if err != nil {
		return err
	}
	pubPEM, err := crypto.EncodeEd25519PublicKeyPEM(pub)
	if err != nil {
		return err
	}
	privPEM, err := crypto.EncodeEd25519PrivateKeyPEM(priv)
	if err != nil {
		return err
	}
	if err := writeExclusiveFile(*pubOut, pubPEM, 0o644, *force); err != nil {
		return err
	}
	if err := writeExclusiveFile(*keyOut, privPEM, 0o600, *force); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "Generated offline admin Ed25519 signing keypair:\n  Public Key:  %s\n  Private Key: %s (0600, keep offline)\n", *pubOut, *keyOut)
	return nil
}

func runDNSToken(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("vauban-ctl dns-token", flag.ContinueOnError)
	fs.SetOutput(stderr)

	secretFile := fs.String("secret-file", "", "Path to file containing sapper's ownership_txt_token HMAC secret")
	domain := fs.String("domain", "", "Owned domain name to derive _vauban-verify.<domain> TXT token for")

	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*secretFile) == "" || strings.TrimSpace(*domain) == "" {
		return errors.New("-secret-file and -domain are required")
	}
	secret, err := server.LoadSecretTokenFile(*secretFile)
	if err != nil {
		return err
	}
	normDomain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(*domain)), ".")
	tok := guard.ComputeDomainOwnershipToken(secret, normDomain)
	fmt.Fprintf(stdout, "%s%s TXT %q\n", guard.OwnershipTXTPrefix, normDomain, tok)
	return nil
}

func runFindings(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("vauban-ctl findings", flag.ContinueOnError)
	fs.SetOutput(stderr)

	serverURL := fs.String("server", envOrDefault("VAUBAN_ADMIN_URL", defaultAdminURL), "vauban-server local/VPN admin URL")
	tokenFile := fs.String("token-file", os.Getenv("VAUBAN_ADMIN_TOKEN_FILE"), "Path to 0600 file containing admin Bearer token")
	tokenFlag := fs.String("token", "", "Admin Bearer token (prefer -token-file or VAUBAN_ADMIN_TOKEN)")
	caCert := fs.String("ca-cert", os.Getenv("VAUBAN_ADMIN_CA_CERT"), "Optional CA certificate PEM for HTTPS admin listener")
	statusFilter := fs.String("status", "open", "Filter findings by status: open, resolved, or all")
	asJSON := fs.Bool("json", false, "Emit JSON output")

	if err := fs.Parse(args); err != nil {
		return err
	}
	tok, err := resolveToken(*tokenFile, *tokenFlag)
	if err != nil {
		return err
	}

	path := "/api/v1/admin/findings"
	if *statusFilter != "" && *statusFilter != "all" {
		path += "?status=" + url.QueryEscape(*statusFilter)
	}

	var resp struct {
		Findings []protocol.SecurityFinding `json:"findings"`
	}
	if err := adminRequest(http.MethodGet, *serverURL, path, tok, *caCert, nil, &resp); err != nil {
		return err
	}

	recs := make([]FindingRecommendation, 0, len(resp.Findings))
	for _, f := range resp.Findings {
		act, cmd := recommendForFinding(f)
		recs = append(recs, FindingRecommendation{
			Finding:            f,
			RecommendedAction:  act,
			SuggestedSignFlags: cmd,
		})
	}

	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(recs)
	}

	if len(recs) == 0 {
		fmt.Fprintln(stdout, "No findings matched the requested filter.")
		return nil
	}

	for _, r := range recs {
		f := r.Finding
		fmt.Fprintf(stdout, "[%s] %s (%s) — %s\n",
			sanitizeTerminal(string(f.Severity)),
			sanitizeTerminal(f.FindingID),
			sanitizeTerminal(string(f.Status)),
			sanitizeTerminal(f.Title),
		)
		fmt.Fprintf(stdout, "  Target:         %s:%d (agent=%s host=%s)\n",
			sanitizeTerminal(f.TargetHost),
			f.Port,
			sanitizeTerminal(nonEmpty(f.AgentID, "unmapped")),
			sanitizeTerminal(nonEmpty(f.Hostname, "-")),
		)
		fmt.Fprintf(stdout, "  Detail:         %s\n", sanitizeTerminal(f.Description))
		if f.Status == protocol.FindingStatusOpen {
			fmt.Fprintf(stdout, "  Recommendation: %s\n", sanitizeTerminal(r.RecommendedAction))
			if r.SuggestedSignFlags != "" {
				fmt.Fprintf(stdout, "  Sign Command:   %s\n", r.SuggestedSignFlags)
			}
		}
		fmt.Fprintln(stdout)
	}
	return nil
}

// recommendForFinding strictly validates server-supplied AgentID and Port before
// building a suggested shell command, preventing a compromised control plane from
// injecting shell syntax into commands pasted on the signing workstation.
func recommendForFinding(f protocol.SecurityFinding) (string, string) {
	validAgent := protocol.IsValidIdentifier(f.AgentID)
	validPort := f.Port >= 1

	switch f.Category {
	case protocol.FindingUnexpectedExposure:
		rec := fmt.Sprintf("Block external inbound TCP/%d via ACTION_APPLY_FIREWALL_RULE (or update policy if intended_public)", f.Port)
		if !validAgent || !validPort {
			return rec + " [map a valid starfort agent_id in HostExposurePolicy before signing]", ""
		}
		cmd := fmt.Sprintf(
			"vauban-ctl sign -key admin_ed25519.key -agent %s -action ACTION_APPLY_FIREWALL_RULE -direction inbound -decision deny -proto tcp -cidr 0.0.0.0/0 -port %d -submit",
			f.AgentID, f.Port,
		)
		return rec, cmd
	case protocol.FindingPostureDrift:
		lowerRule := strings.ToLower(strings.TrimSpace(f.Rule))
		switch {
		case strings.HasPrefix(lowerRule, "ssh"):
			rec := "Harden /etc/ssh/sshd_config and reload sshd via signed ACTION_MANAGE_SERVICE"
			if !validAgent {
				return rec + " [map a valid starfort agent_id in HostExposurePolicy before signing]", ""
			}
			cmd := fmt.Sprintf(
				"vauban-ctl sign -key admin_ed25519.key -agent %s -action ACTION_MANAGE_SERVICE -unit sshd.service -op reload -submit",
				f.AgentID,
			)
			return rec, cmd
		case strings.Contains(lowerRule, "firewall"):
			rec := "Enable host firewall and restrict unintended inbound traffic via ACTION_APPLY_FIREWALL_RULE"
			if !validAgent || !validPort {
				return rec, ""
			}
			cmd := fmt.Sprintf(
				"vauban-ctl sign -key admin_ed25519.key -agent %s -action ACTION_APPLY_FIREWALL_RULE -dir inbound -decision deny -proto tcp -cidr 0.0.0.0/0 -port %d -submit",
				f.AgentID, f.Port,
			)
			return rec, cmd
		case strings.Contains(lowerRule, "update"):
			return "Apply pending security package upgrades via signed ACTION_UPDATE_PACKAGE", ""
		case strings.HasPrefix(lowerRule, "k8s"):
			return "Isolate or restart affected Kubernetes workload via signed ACTION_K8S_APPLY_NETWORK_POLICY, ACTION_K8S_ROLLOUT_RESTART, or ACTION_K8S_SCALE_WORKLOAD", ""
		default:
			rec := "Update reverse-proxy TLS/header/path configuration and trigger signed ACTION_RELOAD_SERVICE or ACTION_MANAGE_SERVICE"
			if !validAgent {
				return rec + " [map a valid starfort agent_id in HostExposurePolicy before signing]", ""
			}
			cmd := fmt.Sprintf(
				"vauban-ctl sign -key admin_ed25519.key -agent %s -action ACTION_RELOAD_SERVICE -unit nginx.service -submit",
				f.AgentID,
			)
			return rec, cmd
		}
	default:
		return "Inspect host configuration and apply an allowlisted signed remediation task", ""
	}
}

func runTasks(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("vauban-ctl tasks", flag.ContinueOnError)
	fs.SetOutput(stderr)

	serverURL := fs.String("server", envOrDefault("VAUBAN_ADMIN_URL", defaultAdminURL), "vauban-server local/VPN admin URL")
	tokenFile := fs.String("token-file", os.Getenv("VAUBAN_ADMIN_TOKEN_FILE"), "Path to 0600 file containing admin Bearer token")
	tokenFlag := fs.String("token", "", "Admin Bearer token")
	caCert := fs.String("ca-cert", os.Getenv("VAUBAN_ADMIN_CA_CERT"), "Optional CA certificate PEM for HTTPS admin listener")
	taskID := fs.String("id", "", "Inspect full details for a single task_id")
	asJSON := fs.Bool("json", false, "Emit JSON output")

	if err := fs.Parse(args); err != nil {
		return err
	}
	tok, err := resolveToken(*tokenFile, *tokenFlag)
	if err != nil {
		return err
	}

	var resp struct {
		Tasks []store.RemediationTaskRecord `json:"tasks"`
	}
	if err := adminRequest(http.MethodGet, *serverURL, "/api/v1/admin/tasks", tok, *caCert, nil, &resp); err != nil {
		return err
	}

	if *taskID != "" {
		for _, rec := range resp.Tasks {
			if rec.Task.TaskID == *taskID {
				enc := json.NewEncoder(stdout)
				enc.SetIndent("", "  ")
				return enc.Encode(rec)
			}
		}
		return fmt.Errorf("task_id %q not found", *taskID)
	}

	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(resp.Tasks)
	}

	if len(resp.Tasks) == 0 {
		fmt.Fprintln(stdout, "No remediation tasks recorded.")
		return nil
	}

	tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "TASK ID\tAGENT\tACTION\tSTATUS\tEXPIRES AT\tDETAIL")
	for _, rec := range resp.Tasks {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n",
			sanitizeTerminal(rec.Task.TaskID),
			sanitizeTerminal(rec.Task.TargetAgentID),
			sanitizeTerminal(string(rec.Task.Action)),
			sanitizeTerminal(rec.Status),
			rec.Task.ExpiresAt.UTC().Format(time.RFC3339),
			sanitizeTerminal(rec.ResultDetail),
		)
	}
	return tw.Flush()
}

func runInspect(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("vauban-ctl inspect", flag.ContinueOnError)
	fs.SetOutput(stderr)

	filePath := fs.String("file", "", "Path to signed or unsigned task JSON file ('-' for stdin)")
	pubKeyPath := fs.String("pub", "", "Optional path to admin Ed25519 public key PEM to verify signature")

	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*filePath) == "" {
		return errors.New("-file is required")
	}

	raw, err := readInputFile(*filePath)
	if err != nil {
		return err
	}

	var task protocol.SignedRemediationTask
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&task); err != nil {
		return fmt.Errorf("parse task JSON: %w", err)
	}

	if err := task.ValidateUnsigned(); err != nil {
		return fmt.Errorf("structural/parameter validation failed: %w", err)
	}

	sigStatus := "UNSIGNED"
	if task.Signature != "" {
		if err := task.Validate(); err != nil {
			return fmt.Errorf("signature format invalid: %w", err)
		}
		sigStatus = "PRESENT (not cryptographically checked; pass -pub to verify)"
		if *pubKeyPath != "" {
			pub, err := loadEd25519Pub(*pubKeyPath)
			if err != nil {
				return err
			}
			verifier, err := crypto.NewRemediationVerifier(pub)
			if err != nil {
				return err
			}
			if err := verifier.Verify(&task); err != nil {
				return fmt.Errorf("Ed25519 verification FAILED: %w", err)
			}
			sigStatus = "VERIFIED OK (Ed25519 signature + freshness valid)"
		}
	}

	paramsJSON, _ := json.Marshal(task.Parameters)
	fmt.Fprintf(stdout, "Task ID:         %s\n", sanitizeTerminal(task.TaskID))
	fmt.Fprintf(stdout, "Target Agent ID: %s\n", sanitizeTerminal(task.TargetAgentID))
	fmt.Fprintf(stdout, "Action:          %s\n", sanitizeTerminal(string(task.Action)))
	fmt.Fprintf(stdout, "Summary:         %s\n", sanitizeTerminal(describeTaskAction(task)))
	fmt.Fprintf(stdout, "Parameters:      %s\n", sanitizeTerminal(string(paramsJSON)))
	fmt.Fprintf(stdout, "Nonce:           %s\n", sanitizeTerminal(task.Nonce))
	fmt.Fprintf(stdout, "Issued At:       %s\n", task.IssuedAt.UTC().Format(time.RFC3339))
	fmt.Fprintf(stdout, "Expires At:      %s\n", task.ExpiresAt.UTC().Format(time.RFC3339))
	fmt.Fprintf(stdout, "Signature:       %s\n", sigStatus)
	return nil
}

func describeTaskAction(task protocol.SignedRemediationTask) string {
	switch task.Action {
	case protocol.ActionReloadService:
		if p := task.Parameters.ReloadService; p != nil {
			return fmt.Sprintf("reload systemd unit %s", p.UnitName)
		}
	case protocol.ActionManageService:
		if p := task.Parameters.ManageService; p != nil {
			return fmt.Sprintf("%s systemd unit %s", p.Operation, p.UnitName)
		}
	case protocol.ActionUpdatePackage:
		if p := task.Parameters.UpdatePackage; p != nil {
			return fmt.Sprintf("upgrade package %s to %s", p.PackageName, p.TargetVersion)
		}
	case protocol.ActionApplyFirewallRule:
		if p := task.Parameters.ApplyFirewallRule; p != nil {
			return fmt.Sprintf("apply %s %s firewall rule for %s/%d from %s", p.Direction, p.Decision, p.Protocol, p.Port, p.SourceCIDR)
		}
	case protocol.ActionRevokeFirewallRule:
		if p := task.Parameters.RevokeFirewallRule; p != nil {
			return fmt.Sprintf("revoke %s %s firewall rule for %s/%d from %s", p.Direction, p.Decision, p.Protocol, p.Port, p.SourceCIDR)
		}
	case protocol.ActionK8sRolloutRestart:
		if p := task.Parameters.K8sRolloutRestart; p != nil {
			return fmt.Sprintf("rollout restart kubernetes %s %s/%s", p.Kind, p.Namespace, p.Name)
		}
	case protocol.ActionK8sScaleWorkload:
		if p := task.Parameters.K8sScaleWorkload; p != nil {
			return fmt.Sprintf("scale kubernetes %s %s/%s to %d replicas", p.Kind, p.Namespace, p.Name, p.Replicas)
		}
	case protocol.ActionK8sApplyNetworkPolicy:
		if p := task.Parameters.K8sApplyNetworkPolicy; p != nil {
			return fmt.Sprintf("apply kubernetes NetworkPolicy %s/%s on %s=%s (deny_ingress=%t deny_egress=%t)",
				p.Namespace, p.PolicyName, p.PodSelectorKey, p.PodSelectorValue, p.DenyIngress, p.DenyEgress)
		}
	}
	return string(task.Action)
}

func runSign(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("vauban-ctl sign", flag.ContinueOnError)
	fs.SetOutput(stderr)

	keyPath := fs.String("key", "", "Path to offline admin Ed25519 private key PEM (required)")
	inFile := fs.String("in", "", "Optional unsigned draft SignedRemediationTask JSON file")
	outFile := fs.String("out", "-", "Output path for signed JSON payload ('-' for stdout)")
	force := fs.Bool("force", false, "Overwrite existing output file")

	taskID := fs.String("task-id", "", "Explicit task ID (auto-generated if omitted)")
	agentID := fs.String("agent", "", "Target starfort agent ID (client cert CN)")
	actionStr := fs.String("action", "", "ActionType: ACTION_RELOAD_SERVICE, ACTION_MANAGE_SERVICE, ACTION_UPDATE_PACKAGE, ACTION_APPLY_FIREWALL_RULE, ACTION_REVOKE_FIREWALL_RULE, ACTION_K8S_ROLLOUT_RESTART, ACTION_K8S_SCALE_WORKLOAD, or ACTION_K8S_APPLY_NETWORK_POLICY")
	ttl := fs.Duration("ttl", 15*time.Minute, "Task expiration TTL (max 24h)")

	unitName := fs.String("unit", "", "Systemd unit for ACTION_RELOAD_SERVICE or ACTION_MANAGE_SERVICE (e.g. nginx.service)")
	var svcOp string
	fs.StringVar(&svcOp, "op", "", "Service operation for ACTION_MANAGE_SERVICE: reload, restart, or stop")
	fs.StringVar(&svcOp, "operation", "", "Alias for -op (reload, restart, or stop)")
	pkgName := fs.String("package", "", "Package name for ACTION_UPDATE_PACKAGE")
	pkgVersion := fs.String("version", "", "Target package version for ACTION_UPDATE_PACKAGE")
	fwDirection := "inbound"
	fs.StringVar(&fwDirection, "direction", "inbound", "Firewall direction: inbound or outbound")
	fs.StringVar(&fwDirection, "dir", "inbound", "Alias for -direction (inbound or outbound)")
	fwDecision := fs.String("decision", "deny", "Firewall verdict: allow or deny")
	fwProto := fs.String("proto", "tcp", "Transport protocol: tcp or udp")
	fwCIDR := fs.String("cidr", "", "Canonical IPv4/IPv6 CIDR for ACTION_APPLY_FIREWALL_RULE or ACTION_REVOKE_FIREWALL_RULE (e.g. 0.0.0.0/0)")
	fwPort := fs.Uint("port", 0, "TCP/UDP port (1..65535) for ACTION_APPLY_FIREWALL_RULE or ACTION_REVOKE_FIREWALL_RULE")

	var k8sNS string
	fs.StringVar(&k8sNS, "ns", "", "Kubernetes namespace (RFC 1123 label) for ACTION_K8S_*")
	fs.StringVar(&k8sNS, "namespace", "", "Alias for -ns")
	k8sKind := fs.String("kind", "", "Kubernetes workload kind: Deployment, DaemonSet, or StatefulSet")
	k8sName := fs.String("name", "", "Kubernetes workload name for ACTION_K8S_ROLLOUT_RESTART or ACTION_K8S_SCALE_WORKLOAD")
	k8sReplicas := fs.Int("replicas", 0, "Target replica count (0..100) for ACTION_K8S_SCALE_WORKLOAD")
	var k8sPolicy string
	fs.StringVar(&k8sPolicy, "policy", "", "NetworkPolicy name for ACTION_K8S_APPLY_NETWORK_POLICY")
	fs.StringVar(&k8sPolicy, "policy-name", "", "Alias for -policy")
	k8sSelKey := fs.String("selector-key", "", "Pod label selector key for ACTION_K8S_APPLY_NETWORK_POLICY")
	var k8sSelVal string
	fs.StringVar(&k8sSelVal, "selector-val", "", "Pod label selector value for ACTION_K8S_APPLY_NETWORK_POLICY")
	fs.StringVar(&k8sSelVal, "selector-value", "", "Alias for -selector-val")
	k8sDenyIngress := fs.Bool("deny-ingress", false, "Default-deny ingress traffic in ACTION_K8S_APPLY_NETWORK_POLICY")
	k8sDenyEgress := fs.Bool("deny-egress", false, "Default-deny egress traffic in ACTION_K8S_APPLY_NETWORK_POLICY")

	submitNow := fs.Bool("submit", false, "Immediately POST the signed payload to vauban-server /api/v1/admin/tasks")
	serverURL := fs.String("server", envOrDefault("VAUBAN_ADMIN_URL", defaultAdminURL), "vauban-server local/VPN admin URL")
	tokenFile := fs.String("token-file", os.Getenv("VAUBAN_ADMIN_TOKEN_FILE"), "Path to 0600 file containing admin Bearer token")
	tokenFlag := fs.String("token", "", "Admin Bearer token")
	caCert := fs.String("ca-cert", os.Getenv("VAUBAN_ADMIN_CA_CERT"), "Optional CA certificate PEM for HTTPS admin listener")

	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*keyPath) == "" {
		return errors.New("-key (offline admin Ed25519 private key path) is required")
	}

	privKey, err := loadEd25519PrivSecure(*keyPath)
	if err != nil {
		return err
	}

	var task protocol.SignedRemediationTask
	if *inFile != "" {
		raw, err := readInputFile(*inFile)
		if err != nil {
			return err
		}
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&task); err != nil {
			return fmt.Errorf("decode input draft task: %w", err)
		}
	} else {
		now := time.Now().UTC()
		id := strings.TrimSpace(*taskID)
		if id == "" {
			id, err = generateTaskID(now)
			if err != nil {
				return err
			}
		}
		act := normalizeActionFlag(*actionStr)
		params, err := buildActionParams(act, signFlagInputs{
			unit:           *unitName,
			op:             svcOp,
			pkg:            *pkgName,
			ver:            *pkgVersion,
			dir:            fwDirection,
			dec:            *fwDecision,
			proto:          *fwProto,
			cidr:           *fwCIDR,
			port:           *fwPort,
			k8sNS:          k8sNS,
			k8sKind:        *k8sKind,
			k8sName:        *k8sName,
			k8sReplicas:    *k8sReplicas,
			k8sPolicy:      k8sPolicy,
			k8sSelKey:      *k8sSelKey,
			k8sSelVal:      k8sSelVal,
			k8sDenyIngress: *k8sDenyIngress,
			k8sDenyEgress:  *k8sDenyEgress,
		})
		if err != nil {
			return err
		}
		task = protocol.SignedRemediationTask{
			TaskID:        id,
			TargetAgentID: strings.TrimSpace(*agentID),
			Action:        act,
			Parameters:    params,
			IssuedAt:      now,
			ExpiresAt:     now.Add(*ttl),
		}
	}

	if err := crypto.SignRemediationTask(privKey, &task); err != nil {
		return fmt.Errorf("sign remediation task: %w", err)
	}

	encoded, err := json.MarshalIndent(task, "", "  ")
	if err != nil {
		return err
	}
	encoded = append(encoded, '\n')

	if *outFile == "" || *outFile == "-" {
		if !*submitNow {
			_, _ = stdout.Write(encoded)
		}
	} else {
		if err := writeExclusiveFile(*outFile, encoded, 0o600, *force); err != nil {
			return fmt.Errorf("write signed task %q: %w", *outFile, err)
		}
		fmt.Fprintf(stderr, "Signed task %s written to %s\n", task.TaskID, *outFile)
	}

	if *submitNow {
		tok, err := resolveToken(*tokenFile, *tokenFlag)
		if err != nil {
			return err
		}
		var created protocol.SignedRemediationTask
		if err := adminRequest(http.MethodPost, *serverURL, "/api/v1/admin/tasks", tok, *caCert, task, &created); err != nil {
			return fmt.Errorf("submit signed task: %w", err)
		}
		fmt.Fprintf(stdout, "Submitted signed remediation task %s for agent %s (%s)\n",
			sanitizeTerminal(created.TaskID), sanitizeTerminal(created.TargetAgentID), sanitizeTerminal(string(created.Action)))
	}
	return nil
}

func runSubmit(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("vauban-ctl submit", flag.ContinueOnError)
	fs.SetOutput(stderr)

	filePath := fs.String("file", "", "Path to pre-signed SignedRemediationTask JSON file ('-' for stdin)")
	pubKeyPath := fs.String("pub", "", "Optional admin Ed25519 public key PEM for local pre-flight check")
	serverURL := fs.String("server", envOrDefault("VAUBAN_ADMIN_URL", defaultAdminURL), "vauban-server local/VPN admin URL")
	tokenFile := fs.String("token-file", os.Getenv("VAUBAN_ADMIN_TOKEN_FILE"), "Path to 0600 file containing admin Bearer token")
	tokenFlag := fs.String("token", "", "Admin Bearer token")
	caCert := fs.String("ca-cert", os.Getenv("VAUBAN_ADMIN_CA_CERT"), "Optional CA certificate PEM for HTTPS admin listener")

	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*filePath) == "" {
		return errors.New("-file is required")
	}
	tok, err := resolveToken(*tokenFile, *tokenFlag)
	if err != nil {
		return err
	}

	raw, err := readInputFile(*filePath)
	if err != nil {
		return err
	}
	var task protocol.SignedRemediationTask
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&task); err != nil {
		return fmt.Errorf("decode signed task JSON: %w", err)
	}
	if err := task.Validate(); err != nil {
		return fmt.Errorf("task validation failed: %w", err)
	}

	if *pubKeyPath != "" {
		pub, err := loadEd25519Pub(*pubKeyPath)
		if err != nil {
			return err
		}
		verifier, err := crypto.NewRemediationVerifier(pub)
		if err != nil {
			return err
		}
		if err := verifier.Verify(&task); err != nil {
			return fmt.Errorf("local Ed25519 signature check failed: %w", err)
		}
	}

	var created protocol.SignedRemediationTask
	if err := adminRequest(http.MethodPost, *serverURL, "/api/v1/admin/tasks", tok, *caCert, task, &created); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "Submitted signed remediation task %s for agent %s (%s)\n",
		sanitizeTerminal(created.TaskID), sanitizeTerminal(created.TargetAgentID), sanitizeTerminal(string(created.Action)))
	return nil
}

func runRevoke(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("vauban-ctl revoke", flag.ContinueOnError)
	fs.SetOutput(stderr)

	serialHex := fs.String("serial", "", "Hexadecimal serial number of compromised client certificate")
	reason := fs.String("reason", "administrative revocation", "Revocation audit reason")
	serverURL := fs.String("server", envOrDefault("VAUBAN_ADMIN_URL", defaultAdminURL), "vauban-server local/VPN admin URL")
	tokenFile := fs.String("token-file", os.Getenv("VAUBAN_ADMIN_TOKEN_FILE"), "Path to 0600 file containing admin Bearer token")
	tokenFlag := fs.String("token", "", "Admin Bearer token")
	caCert := fs.String("ca-cert", os.Getenv("VAUBAN_ADMIN_CA_CERT"), "Optional CA certificate PEM for HTTPS admin listener")

	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*serialHex) == "" {
		return errors.New("-serial is required")
	}
	tok, err := resolveToken(*tokenFile, *tokenFlag)
	if err != nil {
		return err
	}

	payload := map[string]string{
		"serial_hex": strings.TrimSpace(*serialHex),
		"reason":     strings.TrimSpace(*reason),
	}
	var resp map[string]any
	if err := adminRequest(http.MethodPost, *serverURL, "/api/v1/admin/revocations", tok, *caCert, payload, &resp); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "Revoked certificate serial %s\n", sanitizeTerminal(strings.TrimSpace(*serialHex)))
	return nil
}

func resolveToken(tokenFile, tokenFlag string) (string, error) {
	if strings.TrimSpace(tokenFile) != "" {
		return server.LoadSecretTokenFile(strings.TrimSpace(tokenFile))
	}
	if envTok := strings.TrimSpace(os.Getenv("VAUBAN_ADMIN_TOKEN")); envTok != "" {
		return envTok, nil
	}
	if strings.TrimSpace(tokenFlag) != "" {
		return strings.TrimSpace(tokenFlag), nil
	}
	return "", errors.New("admin token required (pass -token-file or set VAUBAN_ADMIN_TOKEN_FILE / VAUBAN_ADMIN_TOKEN)")
}

func normalizeActionFlag(raw string) protocol.ActionType {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "reload-service", "reload_service":
		return protocol.ActionReloadService
	case "manage-service", "manage_service":
		return protocol.ActionManageService
	case "update-package", "update_package":
		return protocol.ActionUpdatePackage
	case "apply-firewall-rule", "apply_firewall_rule":
		return protocol.ActionApplyFirewallRule
	case "revoke-firewall-rule", "revoke_firewall_rule":
		return protocol.ActionRevokeFirewallRule
	case "k8s-rollout-restart", "k8s_rollout_restart":
		return protocol.ActionK8sRolloutRestart
	case "k8s-scale-workload", "k8s_scale_workload":
		return protocol.ActionK8sScaleWorkload
	case "k8s-apply-network-policy", "k8s_apply_network_policy":
		return protocol.ActionK8sApplyNetworkPolicy
	default:
		return protocol.ActionType(strings.TrimSpace(raw))
	}
}

func normalizeK8sKind(raw string) protocol.K8sWorkloadKind {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "deployment":
		return protocol.K8sKindDeployment
	case "daemonset":
		return protocol.K8sKindDaemonSet
	case "statefulset":
		return protocol.K8sKindStatefulSet
	default:
		return protocol.K8sWorkloadKind(strings.TrimSpace(raw))
	}
}

type signFlagInputs struct {
	unit, op, pkg, ver, dir, dec, proto, cidr string
	port                                      uint
	k8sNS, k8sKind, k8sName                   string
	k8sReplicas                               int
	k8sPolicy, k8sSelKey, k8sSelVal           string
	k8sDenyIngress, k8sDenyEgress             bool
}

func buildActionParams(act protocol.ActionType, in signFlagInputs) (protocol.ActionParameters, error) {
	switch act {
	case protocol.ActionReloadService:
		return protocol.ActionParameters{
			ReloadService: &protocol.ReloadServiceParams{UnitName: strings.TrimSpace(in.unit)},
		}, nil
	case protocol.ActionManageService:
		return protocol.ActionParameters{
			ManageService: &protocol.ManageServiceParams{
				UnitName:  strings.TrimSpace(in.unit),
				Operation: protocol.ServiceOperation(strings.ToLower(strings.TrimSpace(in.op))),
			},
		}, nil
	case protocol.ActionUpdatePackage:
		return protocol.ActionParameters{
			UpdatePackage: &protocol.UpdatePackageParams{
				PackageName:   strings.TrimSpace(in.pkg),
				TargetVersion: strings.TrimSpace(in.ver),
			},
		}, nil
	case protocol.ActionApplyFirewallRule:
		if in.port == 0 || in.port > 65535 {
			return protocol.ActionParameters{}, fmt.Errorf("%w: -port must be 1..65535", protocol.ErrInvalidPort)
		}
		return protocol.ActionParameters{
			ApplyFirewallRule: &protocol.ApplyFirewallRuleParams{
				Direction:  protocol.FirewallDirection(strings.TrimSpace(in.dir)),
				Decision:   protocol.FirewallDecision(strings.TrimSpace(in.dec)),
				Protocol:   protocol.TransportProtocol(strings.TrimSpace(in.proto)),
				SourceCIDR: strings.TrimSpace(in.cidr),
				Port:       uint16(in.port),
			},
		}, nil
	case protocol.ActionRevokeFirewallRule:
		if in.port == 0 || in.port > 65535 {
			return protocol.ActionParameters{}, fmt.Errorf("%w: -port must be 1..65535", protocol.ErrInvalidPort)
		}
		return protocol.ActionParameters{
			RevokeFirewallRule: &protocol.ApplyFirewallRuleParams{
				Direction:  protocol.FirewallDirection(strings.TrimSpace(in.dir)),
				Decision:   protocol.FirewallDecision(strings.TrimSpace(in.dec)),
				Protocol:   protocol.TransportProtocol(strings.TrimSpace(in.proto)),
				SourceCIDR: strings.TrimSpace(in.cidr),
				Port:       uint16(in.port),
			},
		}, nil
	case protocol.ActionK8sRolloutRestart:
		return protocol.ActionParameters{
			K8sRolloutRestart: &protocol.K8sRolloutRestartParams{
				Namespace: strings.TrimSpace(in.k8sNS),
				Kind:      normalizeK8sKind(in.k8sKind),
				Name:      strings.TrimSpace(in.k8sName),
			},
		}, nil
	case protocol.ActionK8sScaleWorkload:
		return protocol.ActionParameters{
			K8sScaleWorkload: &protocol.K8sScaleWorkloadParams{
				Namespace: strings.TrimSpace(in.k8sNS),
				Kind:      normalizeK8sKind(in.k8sKind),
				Name:      strings.TrimSpace(in.k8sName),
				Replicas:  in.k8sReplicas,
			},
		}, nil
	case protocol.ActionK8sApplyNetworkPolicy:
		return protocol.ActionParameters{
			K8sApplyNetworkPolicy: &protocol.K8sApplyNetworkPolicyParams{
				Namespace:        strings.TrimSpace(in.k8sNS),
				PolicyName:       strings.TrimSpace(in.k8sPolicy),
				PodSelectorKey:   strings.TrimSpace(in.k8sSelKey),
				PodSelectorValue: strings.TrimSpace(in.k8sSelVal),
				DenyIngress:      in.k8sDenyIngress,
				DenyEgress:       in.k8sDenyEgress,
			},
		}, nil
	default:
		return protocol.ActionParameters{}, fmt.Errorf("%w: %q", protocol.ErrInvalidActionType, act)
	}
}

func loadEd25519PrivSecure(path string) (ed25519.PrivateKey, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("stat private key %q: %w", path, err)
	}
	if runtime.GOOS != "windows" && (info.Mode().Perm()&0o077) != 0 {
		return nil, fmt.Errorf("private signing key %q has insecure permissions %04o (expected 0600)", path, info.Mode().Perm())
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read private key %q: %w", path, err)
	}
	return crypto.ParseEd25519PrivateKeyPEM(raw)
}

func loadEd25519Pub(path string) (ed25519.PublicKey, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("stat public key %q: %w", path, err)
	}
	if runtime.GOOS != "windows" && (info.Mode().Perm()&0o022) != 0 {
		return nil, fmt.Errorf("public key %q has insecure group/world-writable permissions %04o", path, info.Mode().Perm())
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read public key %q: %w", path, err)
	}
	return crypto.ParseEd25519PublicKeyPEM(raw)
}

func writeExclusiveFile(path string, data []byte, perm os.FileMode, force bool) error {
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
	}
	if !force {
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
		if err != nil {
			if errors.Is(err, os.ErrExist) {
				return fmt.Errorf("refusing to overwrite existing file %q (pass -force to overwrite)", path)
			}
			return err
		}
		if _, err := f.Write(data); err != nil {
			_ = f.Close()
			_ = os.Remove(path)
			return err
		}
		_ = f.Close()
		return os.Chmod(path, perm)
	}
	tmp := path + ".tmp"
	_ = os.Remove(tmp)
	if err := os.WriteFile(tmp, data, perm); err != nil {
		return err
	}
	if err := os.Chmod(tmp, perm); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Chmod(path, perm)
}

func readInputFile(path string) ([]byte, error) {
	if path == "-" {
		return io.ReadAll(io.LimitReader(os.Stdin, 2<<20))
	}
	return os.ReadFile(path)
}

func generateTaskID(now time.Time) (string, error) {
	var b [4]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return fmt.Sprintf("task-%s-%s", now.Format("20060102-150405"), hex.EncodeToString(b[:])), nil
}

func adminRequest(method, baseURL, path, token, caCertPath string, reqBody any, respDst any) error {
	cleanBase := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	u, err := url.Parse(cleanBase)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("invalid admin server URL %q", baseURL)
	}

	var reader io.Reader
	if reqBody != nil {
		raw, err := json.Marshal(reqBody)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(raw)
	}

	req, err := http.NewRequest(method, cleanBase+path, reader)
	if err != nil {
		return err
	}
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if strings.TrimSpace(token) != "" {
		req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(token))
	}

	tr := &http.Transport{}
	if strings.TrimSpace(caCertPath) != "" {
		raw, err := os.ReadFile(strings.TrimSpace(caCertPath))
		if err != nil {
			return fmt.Errorf("read admin CA cert %q: %w", caCertPath, err)
		}
		pool := x509.NewCertPool()
		block, _ := pem.Decode(raw)
		if block == nil || block.Type != "CERTIFICATE" {
			return fmt.Errorf("invalid CA CERTIFICATE PEM in %q", caCertPath)
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return err
		}
		pool.AddCert(cert)
		tr.TLSClientConfig = &tls.Config{
			MinVersion: tls.VersionTLS13,
			RootCAs:    pool,
		}
	}

	client := &http.Client{
		Timeout:   15 * time.Second,
		Transport: tr,
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	bodyBytes, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("%s %s returned HTTP %d: %s", method, path, resp.StatusCode, sanitizeTerminal(strings.TrimSpace(string(bodyBytes))))
	}
	if respDst != nil && len(bodyBytes) > 0 {
		if err := json.Unmarshal(bodyBytes, respDst); err != nil {
			return fmt.Errorf("decode server response: %w", err)
		}
	}
	return nil
}

// sanitizeTerminal strips all ASCII C0 (< 0x20, 0x7f) and Unicode C1 (0x80..0x9f)
// control characters (including ESC 0x1b ANSI/OSC terminal escape sequences) from
// server-supplied strings before printing to the administrator's terminal.
func sanitizeTerminal(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) {
			return ' '
		}
		return r
	}, s)
}

func envOrDefault(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func nonEmpty(primary, fallback string) string {
	if primary != "" {
		return primary
	}
	return fallback
}
