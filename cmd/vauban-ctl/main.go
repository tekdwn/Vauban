// Command vauban-ctl is the offline/workstation administrative CLI for Vauban.
// It keeps the administrator Ed25519 private signing key completely off vauban-server
// (Invariant 3), allowing operators to review correlated findings, inspect tasks,
// cryptographically sign approved SignedRemediationTask payloads locally, and
// submit pre-signed tasks to vauban-server's local/VPN admin API.
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"strings"
	"text/tabwriter"
	"time"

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
		return errors.New("missing subcommand (expected findings, tasks, inspect, sign, or submit)")
	}

	switch args[0] {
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
  vauban-ctl findings [-server http://127.0.0.1:9444] [-token ...] [-status open] [-json]
  vauban-ctl tasks    [-server http://127.0.0.1:9444] [-token ...] [-id <task-id>] [-json]
  vauban-ctl inspect  -file <task.json> [-pub admin_ed25519.pub]
  vauban-ctl sign     -key <admin_ed25519.key> -agent <agent-id> -action <action> [action flags] [-out signed.json] [-submit]
  vauban-ctl submit   -file <signed-task.json> [-pub admin_ed25519.pub] [-server http://127.0.0.1:9444] [-token ...]`)
}

// FindingRecommendation pairs an open SecurityFinding with a suggested offline signing command.
type FindingRecommendation struct {
	Finding            protocol.SecurityFinding `json:"finding"`
	RecommendedAction  string                   `json:"recommended_action"`
	SuggestedSignFlags string                   `json:"suggested_sign_command"`
}

func runFindings(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("vauban-ctl findings", flag.ContinueOnError)
	fs.SetOutput(stderr)

	serverURL := fs.String("server", envOrDefault("VAUBAN_ADMIN_URL", defaultAdminURL), "vauban-server local/VPN admin URL")
	token := fs.String("token", os.Getenv("VAUBAN_ADMIN_TOKEN"), "Admin Bearer token")
	statusFilter := fs.String("status", "open", "Filter findings by status: open, resolved, or all")
	asJSON := fs.Bool("json", false, "Emit JSON output")

	if err := fs.Parse(args); err != nil {
		return err
	}

	path := "/api/v1/admin/findings"
	if *statusFilter != "" && *statusFilter != "all" {
		path += "?status=" + url.QueryEscape(*statusFilter)
	}

	var resp struct {
		Findings []protocol.SecurityFinding `json:"findings"`
	}
	if err := adminRequest(http.MethodGet, *serverURL, path, *token, nil, &resp); err != nil {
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
		fmt.Fprintf(stdout, "[%s] %s (%s) — %s\n", f.Severity, f.FindingID, f.Status, f.Title)
		fmt.Fprintf(stdout, "  Target:         %s:%d (agent=%s host=%s)\n",
			f.TargetHost, f.Port, nonEmpty(f.AgentID, "unmapped"), nonEmpty(f.Hostname, "-"))
		fmt.Fprintf(stdout, "  Detail:         %s\n", f.Description)
		if f.Status == protocol.FindingStatusOpen {
			fmt.Fprintf(stdout, "  Recommendation: %s\n", r.RecommendedAction)
			if r.SuggestedSignFlags != "" {
				fmt.Fprintf(stdout, "  Sign Command:   %s\n", r.SuggestedSignFlags)
			}
		}
		fmt.Fprintln(stdout)
	}
	return nil
}

func recommendForFinding(f protocol.SecurityFinding) (string, string) {
	agent := f.AgentID
	if agent == "" {
		agent = "<starfort-agent-id>"
	}
	switch f.Category {
	case protocol.FindingUnexpectedExposure:
		return fmt.Sprintf("Block external inbound TCP/%d via ACTION_APPLY_FIREWALL_RULE (or update policy if intended_public)", f.Port),
			fmt.Sprintf("vauban-ctl sign -key admin_ed25519.key -agent %s -action ACTION_APPLY_FIREWALL_RULE -direction inbound -decision deny -proto tcp -cidr 0.0.0.0/0 -port %d -submit", agent, f.Port)
	case protocol.FindingPostureDrift:
		switch f.Rule {
		case "http_security_headers", "tls_cert_expiry", "tls_protocol":
			return "Update reverse-proxy TLS/header configuration and trigger signed ACTION_RELOAD_SERVICE",
				fmt.Sprintf("vauban-ctl sign -key admin_ed25519.key -agent %s -action ACTION_RELOAD_SERVICE -unit nginx.service -submit", agent)
		}
	}
	return "Inspect host configuration and apply an allowlisted signed remediation task", ""
}

func runTasks(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("vauban-ctl tasks", flag.ContinueOnError)
	fs.SetOutput(stderr)

	serverURL := fs.String("server", envOrDefault("VAUBAN_ADMIN_URL", defaultAdminURL), "vauban-server local/VPN admin URL")
	token := fs.String("token", os.Getenv("VAUBAN_ADMIN_TOKEN"), "Admin Bearer token")
	taskID := fs.String("id", "", "Inspect full details for a single task_id")
	asJSON := fs.Bool("json", false, "Emit JSON output")

	if err := fs.Parse(args); err != nil {
		return err
	}

	var resp struct {
		Tasks []store.RemediationTaskRecord `json:"tasks"`
	}
	if err := adminRequest(http.MethodGet, *serverURL, "/api/v1/admin/tasks", *token, nil, &resp); err != nil {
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
			rec.Task.TaskID,
			rec.Task.TargetAgentID,
			rec.Task.Action,
			rec.Status,
			rec.Task.ExpiresAt.UTC().Format(time.RFC3339),
			rec.ResultDetail,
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
	fmt.Fprintf(stdout, "Task ID:         %s\n", task.TaskID)
	fmt.Fprintf(stdout, "Target Agent ID: %s\n", task.TargetAgentID)
	fmt.Fprintf(stdout, "Action:          %s\n", task.Action)
	fmt.Fprintf(stdout, "Parameters:      %s\n", string(paramsJSON))
	fmt.Fprintf(stdout, "Nonce:           %s\n", task.Nonce)
	fmt.Fprintf(stdout, "Issued At:       %s\n", task.IssuedAt.UTC().Format(time.RFC3339))
	fmt.Fprintf(stdout, "Expires At:      %s\n", task.ExpiresAt.UTC().Format(time.RFC3339))
	fmt.Fprintf(stdout, "Signature:       %s\n", sigStatus)
	return nil
}

func runSign(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("vauban-ctl sign", flag.ContinueOnError)
	fs.SetOutput(stderr)

	keyPath := fs.String("key", "", "Path to offline admin Ed25519 private key PEM (required)")
	inFile := fs.String("in", "", "Optional unsigned draft SignedRemediationTask JSON file")
	outFile := fs.String("out", "-", "Output path for signed JSON payload ('-' for stdout)")

	taskID := fs.String("task-id", "", "Explicit task ID (auto-generated if omitted)")
	agentID := fs.String("agent", "", "Target starfort agent ID (client cert CN)")
	actionStr := fs.String("action", "", "ActionType: ACTION_RELOAD_SERVICE, ACTION_UPDATE_PACKAGE, or ACTION_APPLY_FIREWALL_RULE")
	ttl := fs.Duration("ttl", 15*time.Minute, "Task expiration TTL (max 24h)")

	// Action-specific typed flags (strictly validated; zero raw command strings).
	unitName := fs.String("unit", "", "Systemd unit for ACTION_RELOAD_SERVICE (e.g. nginx.service)")
	pkgName := fs.String("package", "", "Package name for ACTION_UPDATE_PACKAGE")
	pkgVersion := fs.String("version", "", "Target package version for ACTION_UPDATE_PACKAGE")
	fwDirection := fs.String("direction", "inbound", "Firewall direction: inbound or outbound")
	fwDecision := fs.String("decision", "deny", "Firewall verdict: allow or deny")
	fwProto := fs.String("proto", "tcp", "Transport protocol: tcp or udp")
	fwCIDR := fs.String("cidr", "", "Canonical IPv4/IPv6 CIDR for ACTION_APPLY_FIREWALL_RULE (e.g. 0.0.0.0/0)")
	fwPort := fs.Uint("port", 0, "TCP/UDP port (1..65535) for ACTION_APPLY_FIREWALL_RULE")

	submitNow := fs.Bool("submit", false, "Immediately POST the signed payload to vauban-server /api/v1/admin/tasks")
	serverURL := fs.String("server", envOrDefault("VAUBAN_ADMIN_URL", defaultAdminURL), "vauban-server local/VPN admin URL (when -submit is used)")
	token := fs.String("token", os.Getenv("VAUBAN_ADMIN_TOKEN"), "Admin Bearer token (when -submit is used)")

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
		params, err := buildActionParams(act, *unitName, *pkgName, *pkgVersion, *fwDirection, *fwDecision, *fwProto, *fwCIDR, *fwPort)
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
		if err := os.WriteFile(*outFile, encoded, 0o600); err != nil {
			return fmt.Errorf("write signed task %q: %w", *outFile, err)
		}
		fmt.Fprintf(stderr, "Signed task %s written to %s\n", task.TaskID, *outFile)
	}

	if *submitNow {
		var created protocol.SignedRemediationTask
		if err := adminRequest(http.MethodPost, *serverURL, "/api/v1/admin/tasks", *token, task, &created); err != nil {
			return fmt.Errorf("submit signed task: %w", err)
		}
		fmt.Fprintf(stdout, "Submitted signed remediation task %s for agent %s (%s)\n",
			created.TaskID, created.TargetAgentID, created.Action)
	}
	return nil
}

func runSubmit(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("vauban-ctl submit", flag.ContinueOnError)
	fs.SetOutput(stderr)

	filePath := fs.String("file", "", "Path to pre-signed SignedRemediationTask JSON file ('-' for stdin)")
	pubKeyPath := fs.String("pub", "", "Optional admin Ed25519 public key PEM for local pre-flight check")
	serverURL := fs.String("server", envOrDefault("VAUBAN_ADMIN_URL", defaultAdminURL), "vauban-server local/VPN admin URL")
	token := fs.String("token", os.Getenv("VAUBAN_ADMIN_TOKEN"), "Admin Bearer token")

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
	if err := adminRequest(http.MethodPost, *serverURL, "/api/v1/admin/tasks", *token, task, &created); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "Submitted signed remediation task %s for agent %s (%s)\n",
		created.TaskID, created.TargetAgentID, created.Action)
	return nil
}

func normalizeActionFlag(raw string) protocol.ActionType {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "reload-service", "reload_service":
		return protocol.ActionReloadService
	case "update-package", "update_package":
		return protocol.ActionUpdatePackage
	case "apply-firewall-rule", "apply_firewall_rule":
		return protocol.ActionApplyFirewallRule
	default:
		return protocol.ActionType(strings.TrimSpace(raw))
	}
}

func buildActionParams(
	act protocol.ActionType,
	unit, pkg, ver, dir, dec, proto, cidr string,
	port uint,
) (protocol.ActionParameters, error) {
	switch act {
	case protocol.ActionReloadService:
		return protocol.ActionParameters{
			ReloadService: &protocol.ReloadServiceParams{UnitName: strings.TrimSpace(unit)},
		}, nil
	case protocol.ActionUpdatePackage:
		return protocol.ActionParameters{
			UpdatePackage: &protocol.UpdatePackageParams{
				PackageName:   strings.TrimSpace(pkg),
				TargetVersion: strings.TrimSpace(ver),
			},
		}, nil
	case protocol.ActionApplyFirewallRule:
		if port == 0 || port > 65535 {
			return protocol.ActionParameters{}, fmt.Errorf("%w: -port must be 1..65535", protocol.ErrInvalidPort)
		}
		return protocol.ActionParameters{
			ApplyFirewallRule: &protocol.ApplyFirewallRuleParams{
				Direction:  protocol.FirewallDirection(strings.TrimSpace(dir)),
				Decision:   protocol.FirewallDecision(strings.TrimSpace(dec)),
				Protocol:   protocol.TransportProtocol(strings.TrimSpace(proto)),
				SourceCIDR: strings.TrimSpace(cidr),
				Port:       uint16(port),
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
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read public key %q: %w", path, err)
	}
	return crypto.ParseEd25519PublicKeyPEM(raw)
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

func adminRequest(method, baseURL, path, token string, reqBody any, respDst any) error {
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

	client := &http.Client{Timeout: 15 * time.Second}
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
		return fmt.Errorf("%s %s returned HTTP %d: %s", method, path, resp.StatusCode, strings.TrimSpace(string(bodyBytes)))
	}
	if respDst != nil && len(bodyBytes) > 0 {
		if err := json.Unmarshal(bodyBytes, respDst); err != nil {
			return fmt.Errorf("decode server response: %w", err)
		}
	}
	return nil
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
