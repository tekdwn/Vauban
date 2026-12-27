package collector

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tekdwn/Vauban/pkg/protocol"
)

func TestParseProcNetSocketsLittleEndian(t *testing.T) {
	// Realistic /proc/net/tcp sample on x86_64/arm64 Linux:
	// - 00000000:01BB (0.0.0.0:443) state 0A (LISTEN) -> included
	// - 0100007F:1538 (127.0.0.1:5432) state 0A (LISTEN) -> included
	// - 281E140A:C120 (10.20.30.40:49440) -> remote 0101A8C0:01BB state 01 (ESTABLISHED) -> excluded
	tcpSample := `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:01BB 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 20481 1 0000000000000000 100 0 0 10 0
   1: 0100007F:1538 00000000:0000 0A 00000000:00000000 00:00000000 00000000   105        0 31902 1 0000000000000000 100 0 0 10 0
   2: 281E140A:C120 0101A8C0:01BB 01 00000000:00000000 00:00000000 00000000  1000        0 40111 1 0000000000000000 20 4 30 10 -1
`
	tcpSockets, err := ParseProcNetSocketsEndian(strings.NewReader(tcpSample), protocol.ProtocolTCP, false, true)
	if err != nil {
		t.Fatalf("ParseProcNetSocketsEndian(tcp) failed: %v", err)
	}
	if len(tcpSockets) != 2 {
		t.Fatalf("expected 2 listening IPv4 TCP sockets, got %+v", tcpSockets)
	}
	if tcpSockets[0].LocalAddress != "0.0.0.0" || tcpSockets[0].Port != 443 {
		t.Fatalf("socket[0] = %+v, want 0.0.0.0:443", tcpSockets[0])
	}
	if tcpSockets[1].LocalAddress != "127.0.0.1" || tcpSockets[1].Port != 5432 {
		t.Fatalf("socket[1] = %+v, want 127.0.0.1:5432", tcpSockets[1])
	}

	// Realistic /proc/net/tcp6 sample on x86_64/arm64 Linux:
	// - 00000000000000000000000000000000:0016 (:::22) state 0A (LISTEN) -> included
	// - 00000000000000000000000001000000:0277 (::1:631) state 0A (LISTEN) -> included
	// - 00000000000000000000000001000000:9A12 state 06 (TIME_WAIT) -> excluded
	tcp6Sample := `  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000000000000000000000000000:0016 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 18220 1 0000000000000000 100 0 0 10 0
   1: 00000000000000000000000001000000:0277 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 19400 1 0000000000000000 100 0 0 10 0
   2: 00000000000000000000000001000000:9A12 00000000000000000000000001000000:0277 06 00000000:00000000 03:0000012C 00000000     0        0     0 3 0000000000000000
`
	tcp6Sockets, err := ParseProcNetSocketsEndian(strings.NewReader(tcp6Sample), protocol.ProtocolTCP, true, true)
	if err != nil {
		t.Fatalf("ParseProcNetSocketsEndian(tcp6) failed: %v", err)
	}
	if len(tcp6Sockets) != 2 {
		t.Fatalf("expected 2 listening IPv6 TCP sockets, got %+v", tcp6Sockets)
	}
	if tcp6Sockets[0].LocalAddress != "::" || tcp6Sockets[0].Port != 22 {
		t.Fatalf("tcp6[0] = %+v, want :::22", tcp6Sockets[0])
	}
	if tcp6Sockets[1].LocalAddress != "::1" || tcp6Sockets[1].Port != 631 {
		t.Fatalf("tcp6[1] = %+v, want ::1:631", tcp6Sockets[1])
	}

	// Realistic /proc/net/udp sample:
	// - 3500007F:0035 (127.0.0.53:53) rem 00000000:0000 state 07 -> bound listener included
	// - 281E140A:D431 rem 08080808:0035 state 01 -> connected outbound DNS query excluded
	udpSample := `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops
   0: 3500007F:0035 00000000:0000 07 00000000:00000000 00:00000000 00000000   101        0 15111 2 0000000000000000 0
   1: 281E140A:D431 08080808:0035 01 00000000:00000000 00:00000000 00000000  1000        0 55999 2 0000000000000000 0
`
	udpSockets, err := ParseProcNetSocketsEndian(strings.NewReader(udpSample), protocol.ProtocolUDP, false, true)
	if err != nil {
		t.Fatalf("ParseProcNetSocketsEndian(udp) failed: %v", err)
	}
	if len(udpSockets) != 1 || udpSockets[0].LocalAddress != "127.0.0.53" || udpSockets[0].Port != 53 {
		t.Fatalf("udpSockets = %+v, want [127.0.0.53:53]", udpSockets)
	}
}

type fakeCollectorRunner struct {
	calls []string
	dpkg  []byte
	rpm   []byte
	units []byte
}

func (f *fakeCollectorRunner) Run(_ context.Context, binary string, args ...string) ([]byte, error) {
	base := filepath.Base(binary)
	if base == "sh" || base == "bash" || !strings.HasPrefix(binary, "/") {
		return nil, errors.New("expected verified absolute non-shell binary path")
	}
	f.calls = append(f.calls, binary+" "+strings.Join(args, " "))
	switch binary {
	case "/usr/bin/systemctl":
		return f.units, nil
	case "/usr/bin/dpkg-query":
		if f.dpkg != nil {
			return f.dpkg, nil
		}
		return nil, errors.New("dpkg-query not installed")
	case "/usr/bin/rpm":
		if f.rpm != nil {
			return f.rpm, nil
		}
		return nil, errors.New("rpm not installed")
	default:
		return nil, errors.New("unknown binary")
	}
}

func TestFullCollectorWithSyntheticProc(t *testing.T) {
	tmp := t.TempDir()
	procRoot := filepath.Join(tmp, "proc")
	if err := os.MkdirAll(filepath.Join(procRoot, "net"), 0o755); err != nil {
		t.Fatalf("mkdir proc/net: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(procRoot, "sys", "kernel"), 0o755); err != nil {
		t.Fatalf("mkdir proc/sys/kernel: %v", err)
	}

	_ = os.WriteFile(filepath.Join(procRoot, "net", "tcp"), []byte(
		"  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"+
			"   0: 00000000:01BB 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 20481 1 0\n"+
			"   1: 0100007F:1538 00000000:0000 0A 00000000:00000000 00:00000000 00000000   105        0 31902 1 0\n",
	), 0o644)
	_ = os.WriteFile(filepath.Join(procRoot, "sys", "kernel", "osrelease"), []byte("6.1.0-28-amd64\n"), 0o644)

	osRelPath := filepath.Join(tmp, "os-release")
	_ = os.WriteFile(osRelPath, []byte("ID=debian\nVERSION_ID=\"12.8\"\n"), 0o644)

	runner := &fakeCollectorRunner{
		units: []byte("nginx.service loaded active running A high performance web server\nsshd.service loaded active running OpenBSD Secure Shell server\n"),
		dpkg:  []byte("openssl\t3.0.15-1~deb12u1\tamd64\nnginx\t1.22.1-9\tamd64\n"),
	}

	le := true
	fixedNow := time.Date(2026, 12, 22, 14, 15, 0, 0, time.UTC)
	coll := New(Options{
		ProcRoot:      procRoot,
		OSReleasePath: osRelPath,
		HostnameFn:    func() (string, error) { return "web01.internal.vauban.local", nil },
		Runner:        runner,
		NowFn:         func() time.Time { return fixedNow },
		LittleEndian:  &le,
	})

	inv, err := coll.Collect(context.Background(), "starfort-web-01")
	if err != nil {
		t.Fatalf("Collect() failed: %v", err)
	}
	if inv.OS.Distribution != "debian" || inv.OS.Version != "12.8" || inv.OS.KernelVersion != "6.1.0-28-amd64" {
		t.Fatalf("unexpected OS metadata: %+v", inv.OS)
	}
	if len(inv.ListeningSockets) != 2 {
		t.Fatalf("expected 2 sockets, got %+v", inv.ListeningSockets)
	}
	if len(inv.SystemdUnits) != 2 || inv.SystemdUnits[0].Name != "nginx.service" {
		t.Fatalf("unexpected systemd units: %+v", inv.SystemdUnits)
	}
	if len(inv.Packages) != 2 || inv.Packages[0].Name != "openssl" || inv.Packages[0].Manager != "dpkg" {
		t.Fatalf("unexpected packages: %+v", inv.Packages)
	}
}

func TestParseApkInstalledDB(t *testing.T) {
	sample := []byte("C:Q1abc=\nP:musl\nV:1.2.5-r8\nA:x86_64\n\nC:Q1def=\nP:openssl\nV:3.3.2-r4\nA:x86_64\n\n")
	pkgs := ParseApkInstalledDB(sample)
	if len(pkgs) != 2 {
		t.Fatalf("expected 2 apk packages, got %+v", pkgs)
	}
	if pkgs[0].Name != "musl" || pkgs[0].Version != "1.2.5-r8" || pkgs[0].Architecture != "x86_64" || pkgs[0].Manager != "apk" {
		t.Fatalf("unexpected apk pkg[0]: %+v", pkgs[0])
	}
	if pkgs[1].Name != "openssl" || pkgs[1].Version != "3.3.2-r4" {
		t.Fatalf("unexpected apk pkg[1]: %+v", pkgs[1])
	}
}

func TestCollectorHardeningSSHDFirstMatchWinsMatchBlocksAndFirewallDetection(t *testing.T) {
	newSyntheticBase := func(t *testing.T) (string, string, string) {
		t.Helper()
		tmp := t.TempDir()
		procRoot := filepath.Join(tmp, "proc")
		sysRoot := filepath.Join(tmp, "sys")
		if err := os.MkdirAll(filepath.Join(procRoot, "net"), 0o755); err != nil {
			t.Fatalf("mkdir proc/net: %v", err)
		}
		if err := os.MkdirAll(sysRoot, 0o755); err != nil {
			t.Fatalf("mkdir sys: %v", err)
		}
		return tmp, procRoot, sysRoot
	}

	t.Run("Include drop-ins lexical first-match-wins, Match block stop, ufw active, updates count", func(t *testing.T) {
		tmp, procRoot, sysRoot := newSyntheticBase(t)
		sshDir := filepath.Join(tmp, "etc", "ssh")
		dropInDir := filepath.Join(sshDir, "sshd_config.d")
		if err := os.MkdirAll(dropInDir, 0o755); err != nil {
			t.Fatalf("mkdir sshd_config.d: %v", err)
		}

		// 10-hardening.conf comes lexically before 20-legacy.conf and before main sshd_config defaults after Include.
		// Also includes a Match block whose directives must NOT leak into global posture.
		_ = os.WriteFile(filepath.Join(dropInDir, "20-legacy.conf"), []byte(
			"PermitRootLogin yes\nPasswordAuthentication yes\n",
		), 0o644)
		_ = os.WriteFile(filepath.Join(dropInDir, "10-hardening.conf"), []byte(
			"# Hardened bastion drop-in\n"+
				"PermitRootLogin Prohibit-Password # inline comment\n"+
				"Match User rescue\n"+
				"    PasswordAuthentication YES\n",
		), 0o644)

		sshdPath := filepath.Join(sshDir, "sshd_config")
		_ = os.WriteFile(sshdPath, []byte(
			"Include /etc/ssh/sshd_config.d/*.conf\n"+
				"PermitRootLogin YES\n"+
				"PasswordAuthentication=NO\n"+
				"Match Address 10.0.0.0/8\n"+
				"    PermitRootLogin yes\n"+
				"    PasswordAuthentication yes\n",
		), 0o644)

		ufwPath := filepath.Join(tmp, "ufw.conf")
		_ = os.WriteFile(ufwPath, []byte("# ufw config\nENABLED=yes\nLOGLEVEL=low\n"), 0o644)

		updatesPath := filepath.Join(tmp, "updates-available")
		_ = os.WriteFile(updatesPath, []byte(
			"12 updates can be applied immediately.\n"+
				"4 of these updates are standard security updates.\n",
		), 0o644)

		le := true
		coll := New(Options{
			ProcRoot:             procRoot,
			SysRoot:              sysRoot,
			OSReleasePath:        filepath.Join(tmp, "missing-os-release"),
			SSHDConfigPath:       sshdPath,
			UFWConfigPath:        ufwPath,
			UpdatesAvailablePath: updatesPath,
			HostnameFn:           func() (string, error) { return "bastion01.vauban.local", nil },
			Runner:               &fakeCollectorRunner{},
			LittleEndian:         &le,
		})

		inv, err := coll.Collect(context.Background(), "starfort-bastion-01")
		if err != nil {
			t.Fatalf("Collect() failed: %v", err)
		}
		if inv.Hardening == nil || inv.Hardening.SSHConfig == nil {
			t.Fatalf("expected populated Hardening.SSHConfig, got %+v", inv.Hardening)
		}
		// 10-hardening.conf won PermitRootLogin ("prohibit-password") over 20-legacy.conf ("yes") and sshd_config ("yes").
		if got := inv.Hardening.SSHConfig.PermitRootLogin; got != "prohibit-password" {
			t.Fatalf("PermitRootLogin = %q, want %q", got, "prohibit-password")
		}
		// 10-hardening.conf stopped at Match User rescue, so 20-legacy.conf set PasswordAuthentication="yes" before sshd_config's "no"!
		if got := inv.Hardening.SSHConfig.PasswordAuthentication; got != "yes" {
			t.Fatalf("PasswordAuthentication = %q, want %q (from 20-legacy.conf first-match-wins)", got, "yes")
		}
		if !inv.Hardening.FirewallActive || inv.Hardening.FirewallBackendDetected != "ufw" {
			t.Fatalf("expected FirewallActive=true backend=ufw, got %+v", inv.Hardening)
		}
		if inv.Hardening.PendingSecurityUpdates != 4 {
			t.Fatalf("PendingSecurityUpdates = %d, want 4", inv.Hardening.PendingSecurityUpdates)
		}
		if inv.Hardening.UnexpectedSUIDCount != 0 {
			t.Fatalf("UnexpectedSUIDCount = %d, want 0", inv.Hardening.UnexpectedSUIDCount)
		}
	})

	t.Run("Match block in main sshd_config ignored, drop-in without Include directive, iptables proc detection", func(t *testing.T) {
		tmp, procRoot, sysRoot := newSyntheticBase(t)
		sshDir := filepath.Join(tmp, "ssh")
		dropInDir := filepath.Join(sshDir, "sshd_config.d")
		_ = os.MkdirAll(dropInDir, 0o755)

		// Drop-in sets PermitRootLogin without an Include directive in main sshd_config.
		_ = os.WriteFile(filepath.Join(dropInDir, "05-root.conf"), []byte("PermitRootLogin \"NO\"\n"), 0o644)
		sshdPath := filepath.Join(sshDir, "sshd_config")
		_ = os.WriteFile(sshdPath, []byte(
			"PermitRootLogin yes\n"+
				"Match Group wheel\n"+
				"    PasswordAuthentication yes\n",
		), 0o644)

		// ufw disabled, /proc/net/ip_tables_names populated -> iptables active.
		ufwPath := filepath.Join(tmp, "ufw.conf")
		_ = os.WriteFile(ufwPath, []byte("ENABLED=no\n"), 0o644)
		_ = os.WriteFile(filepath.Join(procRoot, "net", "ip_tables_names"), []byte("filter\nnat\n"), 0o644)

		le := true
		coll := New(Options{
			ProcRoot:             procRoot,
			SysRoot:              sysRoot,
			OSReleasePath:        filepath.Join(tmp, "missing-os-release"),
			SSHDConfigPath:       sshdPath,
			UFWConfigPath:        ufwPath,
			UpdatesAvailablePath: filepath.Join(tmp, "missing-updates"),
			HostnameFn:           func() (string, error) { return "app01.vauban.local", nil },
			Runner:               &fakeCollectorRunner{},
			LittleEndian:         &le,
		})

		inv, err := coll.Collect(context.Background(), "starfort-app-01")
		if err != nil {
			t.Fatalf("Collect() failed: %v", err)
		}
		if inv.Hardening == nil || inv.Hardening.SSHConfig == nil {
			t.Fatalf("expected Hardening.SSHConfig, got %+v", inv.Hardening)
		}
		if inv.Hardening.SSHConfig.PermitRootLogin != "no" {
			t.Fatalf("PermitRootLogin = %q, want \"no\"", inv.Hardening.SSHConfig.PermitRootLogin)
		}
		if inv.Hardening.SSHConfig.PasswordAuthentication != "" {
			t.Fatalf("expected PasswordAuthentication inside Match block to be ignored, got %q", inv.Hardening.SSHConfig.PasswordAuthentication)
		}
		if !inv.Hardening.FirewallActive || inv.Hardening.FirewallBackendDetected != "iptables" {
			t.Fatalf("expected FirewallActive=true backend=iptables, got %+v", inv.Hardening)
		}
	})

	t.Run("missing sshd_config and no firewall modules -> SSHConfig nil and FirewallActive false", func(t *testing.T) {
		tmp, procRoot, sysRoot := newSyntheticBase(t)
		le := true
		coll := New(Options{
			ProcRoot:             procRoot,
			SysRoot:              sysRoot,
			OSReleasePath:        filepath.Join(tmp, "missing-os-release"),
			SSHDConfigPath:       filepath.Join(tmp, "no-ssh", "sshd_config"),
			UFWConfigPath:        filepath.Join(tmp, "no-ufw.conf"),
			UpdatesAvailablePath: filepath.Join(tmp, "no-updates"),
			HostnameFn:           func() (string, error) { return "minimal01.vauban.local", nil },
			Runner:               &fakeCollectorRunner{},
			LittleEndian:         &le,
		})

		inv, err := coll.Collect(context.Background(), "starfort-min-01")
		if err != nil {
			t.Fatalf("Collect() failed: %v", err)
		}
		if inv.Hardening == nil {
			t.Fatalf("expected non-nil Hardening posture")
		}
		if inv.Hardening.SSHConfig != nil {
			t.Fatalf("expected nil SSHConfig when sshd_config is missing, got %+v", inv.Hardening.SSHConfig)
		}
		if inv.Hardening.FirewallActive || inv.Hardening.FirewallBackendDetected != "" {
			t.Fatalf("expected FirewallActive=false, got %+v", inv.Hardening)
		}

		// Now add /sys/module/nf_tables and confirm nftables detection.
		if err := os.MkdirAll(filepath.Join(sysRoot, "module", "nf_tables"), 0o755); err != nil {
			t.Fatalf("mkdir nf_tables: %v", err)
		}
		invNft, err := coll.Collect(context.Background(), "starfort-min-01")
		if err != nil {
			t.Fatalf("Collect() with nf_tables failed: %v", err)
		}
		if !invNft.Hardening.FirewallActive || invNft.Hardening.FirewallBackendDetected != "nftables" {
			t.Fatalf("expected FirewallActive=true backend=nftables, got %+v", invNft.Hardening)
		}
	})
}
