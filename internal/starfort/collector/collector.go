package collector

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tekdwn/Vauban/pkg/protocol"
)

// CommandRunner executes a fixed binary with explicit argv (never a shell string).
type CommandRunner interface {
	Run(ctx context.Context, binary string, args ...string) ([]byte, error)
}

// ExecRunner is the production CommandRunner backed by os/exec.CommandContext.
type ExecRunner struct{}

var trustedCollectorBinaries = map[string][]string{
	"systemctl":  {"/usr/bin/systemctl", "/bin/systemctl"},
	"dpkg-query": {"/usr/bin/dpkg-query", "/bin/dpkg-query"},
	"rpm":        {"/usr/bin/rpm", "/bin/rpm"},
}

// Run executes an allowlisted read-only system binary via its verified absolute path
// (never searching the parent process's untrusted PATH and never invoking a shell).
func (ExecRunner) Run(ctx context.Context, binary string, args ...string) ([]byte, error) {
	candidates, ok := trustedCollectorBinaries[filepath.Base(strings.TrimSpace(binary))]
	if !ok {
		return nil, fmt.Errorf("collector: untrusted binary %q", binary)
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
		return nil, fmt.Errorf("collector: binary %q not found in trusted system directories", binary)
	}
	cmd := exec.CommandContext(ctx, resolved, args...)
	cmd.Env = []string{"LC_ALL=C", "PATH=/usr/bin:/bin"}
	return cmd.Output()
}

// Options configures a HostInventory Collector.
type Options struct {
	ProcRoot             string        // Defaults to "/proc"
	SysRoot              string        // Defaults to "/sys"
	OSReleasePath        string        // Defaults to "/etc/os-release"
	ApkInstalledPath     string        // Defaults to "/lib/apk/db/installed"
	SSHDConfigPath       string        // Defaults to "/etc/ssh/sshd_config"
	SSHDConfigDir        string        // Defaults to "<dir(SSHDConfigPath)>/sshd_config.d"
	UFWConfigPath        string        // Defaults to "/etc/ufw/ufw.conf"
	UpdatesAvailablePath string        // Defaults to "/var/lib/update-notifier/updates-available"
	HostnameFn           func() (string, error)
	Runner               CommandRunner // Defaults to ExecRunner{}
	NowFn                func() time.Time
	LittleEndian         *bool        // Optional override for deterministic cross-platform tests
	Kube                 *KubeOptions // Optional read-only pure-Go Kubernetes API posture options
}

// Collector gathers low-privilege read-only HostInventory snapshots.
type Collector struct {
	procRoot             string
	sysRoot              string
	osReleasePath        string
	apkInstalledPath     string
	sshdConfigPath       string
	sshdConfigDir        string
	ufwConfigPath        string
	updatesAvailablePath string
	hostnameFn           func() (string, error)
	runner               CommandRunner
	nowFn                func() time.Time
	littleEndian         bool
	kube                 *KubeOptions
}

// New constructs a Collector with safe defaults.
func New(opts Options) *Collector {
	procRoot := opts.ProcRoot
	if procRoot == "" {
		procRoot = "/proc"
	}
	sysRoot := opts.SysRoot
	if sysRoot == "" {
		sysRoot = "/sys"
	}
	osRel := opts.OSReleasePath
	if osRel == "" {
		osRel = "/etc/os-release"
	}
	apkPath := opts.ApkInstalledPath
	if apkPath == "" {
		apkPath = "/lib/apk/db/installed"
	}
	sshdPath := opts.SSHDConfigPath
	if sshdPath == "" {
		sshdPath = "/etc/ssh/sshd_config"
	}
	sshdDir := opts.SSHDConfigDir
	if sshdDir == "" {
		sshdDir = filepath.Join(filepath.Dir(sshdPath), "sshd_config.d")
	}
	ufwPath := opts.UFWConfigPath
	if ufwPath == "" {
		ufwPath = "/etc/ufw/ufw.conf"
	}
	updatesPath := opts.UpdatesAvailablePath
	if updatesPath == "" {
		updatesPath = "/var/lib/update-notifier/updates-available"
	}
	hostFn := opts.HostnameFn
	if hostFn == nil {
		hostFn = os.Hostname
	}
	runner := opts.Runner
	if runner == nil {
		runner = ExecRunner{}
	}
	nowFn := opts.NowFn
	if nowFn == nil {
		nowFn = time.Now
	}
	le := hostLittleEndian
	if opts.LittleEndian != nil {
		le = *opts.LittleEndian
	}
	var kubeOpts *KubeOptions
	if opts.Kube != nil {
		cp := *opts.Kube
		kubeOpts = &cp
	}

	return &Collector{
		procRoot:             procRoot,
		sysRoot:              sysRoot,
		osReleasePath:        osRel,
		apkInstalledPath:     apkPath,
		sshdConfigPath:       sshdPath,
		sshdConfigDir:        sshdDir,
		ufwConfigPath:        ufwPath,
		updatesAvailablePath: updatesPath,
		hostnameFn:           hostFn,
		runner:               runner,
		nowFn:                nowFn,
		littleEndian:         le,
		kube:                 kubeOpts,
	}
}

// Collect gathers a point-in-time read-only HostInventory for agentID.
func (c *Collector) Collect(ctx context.Context, agentID string) (protocol.HostInventory, error) {
	hostname, err := c.hostnameFn()
	if err != nil {
		return protocol.HostInventory{}, fmt.Errorf("collector: resolve hostname: %w", err)
	}
	hostname = sanitizeHostname(hostname)

	osMeta := c.collectOSMetadata()
	sockets, err := c.collectProcListeningSockets()
	if err != nil {
		return protocol.HostInventory{}, err
	}

	cmdCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

	units := c.collectSystemdUnits(cmdCtx)
	pkgs := c.collectInstalledPackages(cmdCtx)
	hardening := c.collectHardeningPosture(units)
	var k8sPosture *protocol.KubernetesPosture
	if c.kube != nil && c.kube.Enabled {
		k8sPosture = c.collectKubernetesPosture(cmdCtx, hostname)
	}

	inv := protocol.HostInventory{
		AgentID:          agentID,
		Hostname:         hostname,
		CollectedAt:      c.nowFn().UTC(),
		OS:               osMeta,
		ListeningSockets: sockets,
		SystemdUnits:     units,
		Packages:         pkgs,
		Hardening:        hardening,
		Kubernetes:       k8sPosture,
	}
	if err := inv.Validate(); err != nil {
		return protocol.HostInventory{}, err
	}
	return inv, nil
}

func (c *Collector) collectProcListeningSockets() ([]protocol.ListeningSocket, error) {
	targets := []struct {
		rel   string
		proto protocol.TransportProtocol
		ipv6  bool
	}{
		{rel: filepath.Join("net", "tcp"), proto: protocol.ProtocolTCP, ipv6: false},
		{rel: filepath.Join("net", "tcp6"), proto: protocol.ProtocolTCP, ipv6: true},
		{rel: filepath.Join("net", "udp"), proto: protocol.ProtocolUDP, ipv6: false},
		{rel: filepath.Join("net", "udp6"), proto: protocol.ProtocolUDP, ipv6: true},
	}

	var allEntries []procSocketEntry
	inodes := make(map[uint64]struct{})

	for _, t := range targets {
		fullPath := filepath.Join(c.procRoot, t.rel)
		f, err := os.Open(fullPath)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return nil, fmt.Errorf("collector: open %s: %w", fullPath, err)
		}
		entries, parseErr := parseProcNetEntries(f, t.proto, t.ipv6, c.littleEndian)
		_ = f.Close()
		if parseErr != nil {
			return nil, fmt.Errorf("collector: parse %s: %w", fullPath, parseErr)
		}
		for _, e := range entries {
			if e.inode != 0 {
				inodes[e.inode] = struct{}{}
			}
			allEntries = append(allEntries, e)
		}
	}

	owners := resolveInodeProcesses(c.procRoot, inodes)
	sockets := make([]protocol.ListeningSocket, 0, len(allEntries))
	for _, e := range allEntries {
		sock := e.socket
		if owner, ok := owners[e.inode]; ok {
			sock.PID = owner.pid
			sock.ProcessName = owner.name
		}
		sockets = append(sockets, sock)
	}
	return sockets, nil
}

func (c *Collector) collectOSMetadata() protocol.OSMetadata {
	meta := protocol.OSMetadata{
		Family:       runtime.GOOS,
		Architecture: runtime.GOARCH,
	}

	if raw, err := os.ReadFile(c.osReleasePath); err == nil {
		kv := parseKeyValueFile(raw)
		meta.Distribution = kv["ID"]
		meta.Version = kv["VERSION_ID"]
	}
	kernelPath := filepath.Join(c.procRoot, "sys", "kernel", "osrelease")
	if raw, err := os.ReadFile(kernelPath); err == nil {
		meta.KernelVersion = strings.TrimSpace(string(raw))
	}
	return meta
}

func (c *Collector) collectSystemdUnits(ctx context.Context) []protocol.SystemdUnit {
	out, err := c.runner.Run(
		ctx,
		"/usr/bin/systemctl",
		"list-units",
		"--type=service",
		"--state=active",
		"--no-pager",
		"--no-legend",
		"--plain",
	)
	if err != nil {
		return nil
	}
	return ParseSystemdUnits(out)
}

func (c *Collector) collectInstalledPackages(ctx context.Context) []protocol.InstalledPackage {
	if out, err := c.runner.Run(
		ctx,
		"/usr/bin/dpkg-query",
		"-W",
		"-f=${Package}\t${Version}\t${Architecture}\n",
	); err == nil {
		return ParseDpkgQueryOutput(out)
	}

	if out, err := c.runner.Run(
		ctx,
		"/usr/bin/rpm",
		"-qa",
		"--queryformat",
		"%{NAME}\t%{VERSION}-%{RELEASE}\t%{ARCH}\n",
	); err == nil {
		return ParseRPMQueryOutput(out)
	}

	if c.apkInstalledPath != "" {
		if raw, err := os.ReadFile(c.apkInstalledPath); err == nil {
			return ParseApkInstalledDB(raw)
		}
	}

	return nil
}

// ParseApkInstalledDB parses Alpine Linux's /lib/apk/db/installed database natively
// in Go without spawning any external process.
func ParseApkInstalledDB(raw []byte) []protocol.InstalledPackage {
	var pkgs []protocol.InstalledPackage
	var curName, curVer, curArch string
	flush := func() {
		if curName != "" && curVer != "" {
			pkgs = append(pkgs, protocol.InstalledPackage{
				Name:         curName,
				Version:      curVer,
				Architecture: curArch,
				Manager:      "apk",
			})
		}
		curName, curVer, curArch = "", "", ""
	}

	scanner := bufio.NewScanner(bytes.NewReader(raw))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			flush()
			continue
		}
		switch {
		case strings.HasPrefix(line, "P:"):
			curName = strings.TrimSpace(line[2:])
		case strings.HasPrefix(line, "V:"):
			curVer = strings.TrimSpace(line[2:])
		case strings.HasPrefix(line, "A:"):
			curArch = strings.TrimSpace(line[2:])
		}
	}
	flush()
	return pkgs
}

// ParseSystemdUnits parses plain `--no-legend --plain` output from `systemctl list-units`.
func ParseSystemdUnits(raw []byte) []protocol.SystemdUnit {
	var units []protocol.SystemdUnit
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 4 {
			continue
		}
		name := fields[0]
		if !strings.HasSuffix(name, ".service") {
			continue
		}
		units = append(units, protocol.SystemdUnit{
			Name:        name,
			LoadState:   fields[1],
			ActiveState: fields[2],
			SubState:    fields[3],
		})
	}
	return units
}

// ParseDpkgQueryOutput parses tab-separated rows produced by dpkg-query -W.
func ParseDpkgQueryOutput(raw []byte) []protocol.InstalledPackage {
	return parseTabPackages(raw, "dpkg")
}

// ParseRPMQueryOutput parses tab-separated rows produced by rpm -qa --queryformat.
func ParseRPMQueryOutput(raw []byte) []protocol.InstalledPackage {
	return parseTabPackages(raw, "rpm")
}

func parseTabPackages(raw []byte, manager string) []protocol.InstalledPackage {
	var pkgs []protocol.InstalledPackage
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		parts := strings.Split(line, "\t")
		if len(parts) < 2 {
			continue
		}
		name := strings.TrimSpace(parts[0])
		ver := strings.TrimSpace(parts[1])
		if name == "" || ver == "" {
			continue
		}
		var arch string
		if len(parts) >= 3 {
			arch = strings.TrimSpace(parts[2])
		}
		pkgs = append(pkgs, protocol.InstalledPackage{
			Name:         name,
			Version:      ver,
			Architecture: arch,
			Manager:      manager,
		})
	}
	return pkgs
}

func parseKeyValueFile(raw []byte) map[string]string {
	out := make(map[string]string)
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		v = strings.Trim(strings.TrimSpace(v), `"'`)
		out[strings.TrimSpace(k)] = v
	}
	return out
}

func sanitizeHostname(raw string) string {
	h := strings.ToLower(strings.TrimSpace(raw))
	if h == "" {
		return "localhost"
	}
	// Replace underscores (sometimes present on Windows dev boxes) with hyphens so RFC 1123 validation passes.
	h = strings.ReplaceAll(h, "_", "-")
	return h
}

func (c *Collector) collectHardeningPosture(units []protocol.SystemdUnit) *protocol.HostHardeningPosture {
	fwActive, fwBackend := c.detectFirewallPosture(units)
	return &protocol.HostHardeningPosture{
		SSHConfig:               c.collectSSHHardening(),
		PendingSecurityUpdates:  c.collectPendingSecurityUpdates(),
		FirewallActive:          fwActive,
		FirewallBackendDetected: fwBackend,
		UnexpectedSUIDCount:     0,
	}
}

type sshdParseState struct {
	permitRootLogin string
	passwordAuth    string
	anyFileRead     bool
	visited         map[string]struct{}
}

func (c *Collector) collectSSHHardening() *protocol.SSHHardeningCheck {
	st := &sshdParseState{
		visited: make(map[string]struct{}),
	}

	mainRaw, mainOK := readBoundedFile(c.sshdConfigPath, 256*1024)
	if mainOK && sshdHasGlobalInclude(mainRaw) {
		c.parseSSHDBytes(mainRaw, filepath.Dir(c.sshdConfigPath), 0, st)
	} else {
		if c.sshdConfigDir != "" {
			if matches, err := filepath.Glob(filepath.Join(c.sshdConfigDir, "*.conf")); err == nil {
				slices.Sort(matches)
				for _, m := range matches {
					c.parseSSHDFile(m, 1, st)
				}
			}
		}
		if mainOK {
			st.anyFileRead = true
			st.visited[filepath.Clean(c.sshdConfigPath)] = struct{}{}
			c.parseSSHDBytes(mainRaw, filepath.Dir(c.sshdConfigPath), 0, st)
		}
	}

	if !st.anyFileRead {
		return nil
	}
	return &protocol.SSHHardeningCheck{
		PermitRootLogin:        st.permitRootLogin,
		PasswordAuthentication: st.passwordAuth,
	}
}

func (c *Collector) parseSSHDFile(path string, depth int, st *sshdParseState) {
	if depth > 2 {
		return
	}
	clean := filepath.Clean(path)
	if _, seen := st.visited[clean]; seen {
		return
	}
	raw, ok := readBoundedFile(clean, 256*1024)
	if !ok {
		return
	}
	st.visited[clean] = struct{}{}
	st.anyFileRead = true
	c.parseSSHDBytes(raw, filepath.Dir(clean), depth, st)
}

func (c *Collector) parseSSHDBytes(raw []byte, baseDir string, depth int, st *sshdParseState) {
	st.anyFileRead = true
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	for scanner.Scan() {
		key, rest, ok := splitSSHDDirective(scanner.Text())
		if !ok {
			continue
		}
		switch key {
		case "match":
			// Stop before Match blocks so conditional rules never override global effective values.
			return
		case "include":
			if depth >= 2 {
				continue
			}
			for _, pat := range extractSSHDIncludePatterns(rest) {
				resolvedPat := c.resolveSSHDIncludePattern(pat, baseDir)
				matches, err := filepath.Glob(resolvedPat)
				if err != nil {
					continue
				}
				slices.Sort(matches)
				for _, m := range matches {
					c.parseSSHDFile(m, depth+1, st)
				}
			}
		case "permitrootlogin":
			if st.permitRootLogin == "" {
				if val := firstSSHDValueToken(rest); val != "" {
					st.permitRootLogin = val
				}
			}
		case "passwordauthentication":
			if st.passwordAuth == "" {
				if val := firstSSHDValueToken(rest); val != "" {
					st.passwordAuth = val
				}
			}
		}
	}
}

func (c *Collector) resolveSSHDIncludePattern(pat, baseDir string) string {
	const defaultDropInPrefix = "/etc/ssh/sshd_config.d/"
	if strings.HasPrefix(pat, defaultDropInPrefix) && c.sshdConfigDir != "" && filepath.Clean(c.sshdConfigDir) != "/etc/ssh/sshd_config.d" {
		return filepath.Join(c.sshdConfigDir, strings.TrimPrefix(pat, defaultDropInPrefix))
	}
	if !filepath.IsAbs(pat) {
		return filepath.Join(baseDir, pat)
	}
	return pat
}

func sshdHasGlobalInclude(raw []byte) bool {
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	for scanner.Scan() {
		key, _, ok := splitSSHDDirective(scanner.Text())
		if !ok {
			continue
		}
		if key == "match" {
			return false
		}
		if key == "include" {
			return true
		}
	}
	return false
}

func splitSSHDDirective(line string) (string, string, bool) {
	line = strings.TrimSpace(line)
	if line == "" || strings.HasPrefix(line, "#") {
		return "", "", false
	}
	idx := strings.IndexAny(line, " \t=")
	if idx < 0 {
		return strings.ToLower(line), "", true
	}
	if idx == 0 {
		return "", "", false
	}
	key := strings.ToLower(strings.TrimSpace(line[:idx]))
	rest := strings.TrimSpace(line[idx:])
	if after, hasEq := strings.CutPrefix(rest, "="); hasEq {
		rest = strings.TrimSpace(after)
	}
	return key, rest, key != ""
}

func firstSSHDValueToken(rest string) string {
	rest = strings.TrimSpace(rest)
	if rest == "" {
		return ""
	}
	if strings.HasPrefix(rest, "\"") {
		if end := strings.IndexByte(rest[1:], '"'); end >= 0 {
			val := strings.ToLower(strings.TrimSpace(rest[1 : 1+end]))
			if !protocol.ContainsShellMetacharacters(val) {
				return val
			}
		}
		return ""
	}
	if end := strings.IndexAny(rest, " \t#"); end >= 0 {
		rest = rest[:end]
	}
	val := strings.ToLower(strings.TrimSpace(rest))
	if protocol.ContainsShellMetacharacters(val) {
		return ""
	}
	return val
}

func extractSSHDIncludePatterns(rest string) []string {
	var patterns []string
	for _, field := range strings.Fields(rest) {
		if strings.HasPrefix(field, "#") {
			break
		}
		cleaned := strings.Trim(field, `"'`)
		if cleaned != "" {
			patterns = append(patterns, cleaned)
		}
	}
	return patterns
}

func (c *Collector) detectFirewallPosture(units []protocol.SystemdUnit) (bool, string) {
	var ufwExplicitDisabled bool
	if raw, ok := readBoundedFile(c.ufwConfigPath, 16*1024); ok {
		kv := parseKeyValueFile(raw)
		switch strings.ToLower(strings.TrimSpace(kv["ENABLED"])) {
		case "yes", "true":
			return true, "ufw"
		case "no", "false":
			ufwExplicitDisabled = true
		}
	}

	activeUnits := make(map[string]bool, len(units))
	for _, u := range units {
		if u.ActiveState == "active" {
			activeUnits[u.Name] = true
		}
	}
	if activeUnits["ufw.service"] && !ufwExplicitDisabled {
		return true, "ufw"
	}
	if activeUnits["firewalld.service"] {
		return true, "firewalld"
	}
	if activeUnits["nftables.service"] {
		return true, "nftables"
	}
	if activeUnits["iptables.service"] || activeUnits["netfilter-persistent.service"] {
		return true, "iptables"
	}

	if raw, ok := readBoundedFile(filepath.Join(c.procRoot, "net", "ip_tables_names"), 16*1024); ok {
		if strings.TrimSpace(string(raw)) != "" {
			return true, "iptables"
		}
	}
	if pathExists(filepath.Join(c.sysRoot, "module", "nf_tables")) {
		return true, "nftables"
	}
	if pathExists(filepath.Join(c.sysRoot, "module", "ip_tables")) {
		return true, "iptables"
	}
	if pathExists(filepath.Join(c.procRoot, "net", "nf_conntrack")) {
		return true, "netfilter"
	}
	return false, ""
}

func (c *Collector) collectPendingSecurityUpdates() int {
	raw, ok := readBoundedFile(c.updatesAvailablePath, 16*1024)
	if !ok {
		return 0
	}
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		lower := strings.ToLower(line)
		if !strings.Contains(lower, "security update") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		if n, err := strconv.Atoi(fields[0]); err == nil && n >= 0 {
			return n
		}
	}
	return 0
}

func readBoundedFile(path string, maxBytes int64) ([]byte, bool) {
	if strings.TrimSpace(path) == "" {
		return nil, false
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, false
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxBytes))
	if err != nil {
		return nil, false
	}
	return data, true
}

func pathExists(path string) bool {
	if strings.TrimSpace(path) == "" {
		return false
	}
	_, err := os.Stat(path)
	return err == nil
}
