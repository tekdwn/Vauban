package collector

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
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
	ProcRoot         string        // Defaults to "/proc"
	OSReleasePath    string        // Defaults to "/etc/os-release"
	ApkInstalledPath string        // Defaults to "/lib/apk/db/installed"
	HostnameFn       func() (string, error)
	Runner           CommandRunner // Defaults to ExecRunner{}
	NowFn            func() time.Time
	LittleEndian     *bool         // Optional override for deterministic cross-platform tests
}

// Collector gathers low-privilege read-only HostInventory snapshots.
type Collector struct {
	procRoot         string
	osReleasePath    string
	apkInstalledPath string
	hostnameFn       func() (string, error)
	runner           CommandRunner
	nowFn            func() time.Time
	littleEndian     bool
}

// New constructs a Collector with safe defaults.
func New(opts Options) *Collector {
	procRoot := opts.ProcRoot
	if procRoot == "" {
		procRoot = "/proc"
	}
	osRel := opts.OSReleasePath
	if osRel == "" {
		osRel = "/etc/os-release"
	}
	apkPath := opts.ApkInstalledPath
	if apkPath == "" {
		apkPath = "/lib/apk/db/installed"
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

	return &Collector{
		procRoot:         procRoot,
		osReleasePath:    osRel,
		apkInstalledPath: apkPath,
		hostnameFn:       hostFn,
		runner:           runner,
		nowFn:            nowFn,
		littleEndian:     le,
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

	inv := protocol.HostInventory{
		AgentID:          agentID,
		Hostname:         hostname,
		CollectedAt:      c.nowFn().UTC(),
		OS:               osMeta,
		ListeningSockets: sockets,
		SystemdUnits:     units,
		Packages:         pkgs,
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
