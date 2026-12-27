package protocol

import (
	"fmt"
	"net/netip"
	"time"
)

// HostInventory represents a read-only point-in-time snapshot of an internal host
// collected by a starfort defensive agent.
type HostInventory struct {
	AgentID          string                       `json:"agent_id"`
	Hostname         string                       `json:"hostname"`
	CollectedAt      time.Time                    `json:"collected_at"`
	OS               OSMetadata                   `json:"os"`
	ListeningSockets []ListeningSocket            `json:"listening_sockets"`
	SystemdUnits     []SystemdUnit                `json:"systemd_units,omitempty"`
	Containers       []ContainerSummary           `json:"containers,omitempty"`
	Packages         []InstalledPackage           `json:"packages,omitempty"`
	Remediation      *HostRemediationCapabilities `json:"remediation,omitempty"`
}

// HostRemediationCapabilities summarizes what a starfort host permits locally
// (read-only mode and allowlisted remediation targets) so the control plane UI
// can clearly indicate whether an issue can be remediated directly or requires
// updating the host's local allowlist/mode first.
type HostRemediationCapabilities struct {
	ReadOnly             bool     `json:"read_only"`
	AllowedServices      []string `json:"allowed_services,omitempty"`
	AllowedPackages      []string `json:"allowed_packages,omitempty"`
	AllowedFirewallPorts []uint16 `json:"allowed_firewall_ports,omitempty"`
	FirewallBackend      string   `json:"firewall_backend,omitempty"`
	PackageManager       string   `json:"package_manager,omitempty"`
}

// OSMetadata describes the host operating system and kernel environment.
type OSMetadata struct {
	Family        string `json:"family"`         // e.g., "linux", "windows"
	Distribution  string `json:"distribution"`   // e.g., "debian", "ubuntu"
	Version       string `json:"version"`        // e.g., "12.8"
	KernelVersion string `json:"kernel_version"` // e.g., "6.1.0-28-amd64"
	Architecture  string `json:"architecture"`   // e.g., "amd64", "arm64"
}

// ListeningSocket describes a bound listening TCP or UDP socket on the internal host.
type ListeningSocket struct {
	Protocol     TransportProtocol `json:"protocol"`
	LocalAddress string            `json:"local_address"`
	Port         uint16            `json:"port"`
	ProcessName  string            `json:"process_name,omitempty"`
	PID          int               `json:"pid,omitempty"`
}

// SystemdUnit represents the state of an active or managed systemd service unit.
type SystemdUnit struct {
	Name        string `json:"name"`
	LoadState   string `json:"load_state,omitempty"`
	ActiveState string `json:"active_state"`
	SubState    string `json:"sub_state,omitempty"`
}

// ContainerSummary represents an active workload container running on the host.
type ContainerSummary struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Image   string `json:"image"`
	Runtime string `json:"runtime"` // e.g., "docker", "containerd", "podman"
	State   string `json:"state"`   // e.g., "running"
}

// InstalledPackage records an installed OS software package and its version.
type InstalledPackage struct {
	Name         string `json:"name"`
	Version      string `json:"version"`
	Architecture string `json:"architecture,omitempty"`
	Manager      string `json:"manager,omitempty"` // e.g., "dpkg", "rpm", "apk"
}

// Validate checks structural and syntactic validity of a HostInventory payload.
func (inv *HostInventory) Validate() error {
	if inv == nil {
		return fmt.Errorf("%w: nil HostInventory", ErrInvalidIdentifier)
	}
	if err := validateIdentifier("agent_id", inv.AgentID); err != nil {
		return err
	}
	if err := validateHostname(inv.Hostname); err != nil {
		return err
	}
	if inv.CollectedAt.IsZero() {
		return fmt.Errorf("%w: collected_at is required", ErrInvalidTimestamp)
	}
	if inv.OS.Family == "" || inv.OS.Architecture == "" {
		return fmt.Errorf("protocol: os.family and os.architecture are required")
	}
	for i, sock := range inv.ListeningSockets {
		if !sock.Protocol.IsValid() {
			return fmt.Errorf("%w: listening_sockets[%d].protocol=%q", ErrInvalidProtocol, i, sock.Protocol)
		}
		if addr, err := netip.ParseAddr(sock.LocalAddress); err != nil || !addr.IsValid() {
			return fmt.Errorf("%w: listening_sockets[%d].local_address=%q", ErrInvalidAddress, i, sock.LocalAddress)
		}
		if sock.Port == 0 {
			return fmt.Errorf("%w: listening_sockets[%d].port=0", ErrInvalidPort, i)
		}
		if sock.PID < 0 {
			return fmt.Errorf("protocol: listening_sockets[%d].pid cannot be negative", i)
		}
	}
	for i, unit := range inv.SystemdUnits {
		if unit.Name == "" || unit.ActiveState == "" {
			return fmt.Errorf("protocol: systemd_units[%d] requires name and active_state", i)
		}
	}
	for i, ctr := range inv.Containers {
		if ctr.ID == "" || ctr.Name == "" || ctr.Image == "" {
			return fmt.Errorf("protocol: containers[%d] requires id, name, and image", i)
		}
	}
	for i, pkg := range inv.Packages {
		if pkg.Name == "" || pkg.Version == "" {
			return fmt.Errorf("protocol: packages[%d] requires name and version", i)
		}
	}
	if inv.Remediation != nil {
		for i, svc := range inv.Remediation.AllowedServices {
			if ContainsShellMetacharacters(svc) {
				return fmt.Errorf("%w in remediation.allowed_services[%d]", ErrShellMetacharDetected, i)
			}
			if svc == "" {
				return fmt.Errorf("protocol: remediation.allowed_services[%d] cannot be empty", i)
			}
		}
		for i, pkg := range inv.Remediation.AllowedPackages {
			if ContainsShellMetacharacters(pkg) {
				return fmt.Errorf("%w in remediation.allowed_packages[%d]", ErrShellMetacharDetected, i)
			}
			if pkg == "" {
				return fmt.Errorf("protocol: remediation.allowed_packages[%d] cannot be empty", i)
			}
		}
		for i, port := range inv.Remediation.AllowedFirewallPorts {
			if port == 0 {
				return fmt.Errorf("%w: remediation.allowed_firewall_ports[%d]=0", ErrInvalidPort, i)
			}
		}
		if ContainsShellMetacharacters(inv.Remediation.FirewallBackend) {
			return fmt.Errorf("%w in remediation.firewall_backend", ErrShellMetacharDetected)
		}
		if ContainsShellMetacharacters(inv.Remediation.PackageManager) {
			return fmt.Errorf("%w in remediation.package_manager", ErrShellMetacharDetected)
		}
	}
	return nil
}
