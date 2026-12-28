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
	Hardening        *HostHardeningPosture        `json:"hardening,omitempty"`
	Kubernetes       *KubernetesPosture           `json:"kubernetes,omitempty"`
}

// K8sPodSummary summarizes a Kubernetes pod observed by starfort for security posture correlation.
type K8sPodSummary struct {
	Namespace      string `json:"namespace"`
	Name           string `json:"name"`
	NodeName       string `json:"node_name,omitempty"`
	Phase          string `json:"phase,omitempty"`
	ServiceAccount string `json:"service_account,omitempty"`
	WorkloadKind   string `json:"workload_kind,omitempty"`
	WorkloadName   string `json:"workload_name,omitempty"`
	Image          string `json:"image,omitempty"`
	Privileged     bool   `json:"privileged,omitempty"`
	HostNetwork    bool   `json:"host_network,omitempty"`
	HostPID        bool   `json:"host_pid,omitempty"`
	RunAsRoot      bool   `json:"run_as_root,omitempty"`
	ReadOnlyRootFS bool   `json:"read_only_root_fs,omitempty"`
}

// K8sServiceExposure describes an externally exposed Kubernetes Service (NodePort, LoadBalancer, or ExternalIPs).
type K8sServiceExposure struct {
	Namespace   string   `json:"namespace"`
	Name        string   `json:"name"`
	Type        string   `json:"type"`
	Ports       []uint16 `json:"ports,omitempty"`
	NodePorts   []uint16 `json:"node_ports,omitempty"`
	ExternalIPs []string `json:"external_ips,omitempty"`
}

// K8sIngressExposure describes a Kubernetes Ingress resource and its TLS posture.
type K8sIngressExposure struct {
	Namespace string   `json:"namespace"`
	Name      string   `json:"name"`
	Hosts     []string `json:"hosts,omitempty"`
	TLSHosts  []string `json:"tls_hosts,omitempty"`
	HasTLS    bool     `json:"has_tls"`
}

// KubernetesPosture summarizes read-only Kubernetes cluster/node observations reported by starfort.
type KubernetesPosture struct {
	ClusterName string               `json:"cluster_name"`
	NodeName    string               `json:"node_name"`
	K8sVersion  string               `json:"k8s_version,omitempty"`
	Pods        []K8sPodSummary      `json:"pods,omitempty"`
	Services    []K8sServiceExposure `json:"services,omitempty"`
	Ingresses   []K8sIngressExposure `json:"ingresses,omitempty"`
}

// SSHHardeningCheck captures effective sshd security directives reported by starfort.
type SSHHardeningCheck struct {
	PermitRootLogin        string `json:"permit_root_login,omitempty"`
	PasswordAuthentication string `json:"password_authentication,omitempty"`
}

// HostHardeningPosture summarizes read-only local host hardening observations collected by starfort.
type HostHardeningPosture struct {
	SSHConfig               *SSHHardeningCheck `json:"ssh_config,omitempty"`
	PendingSecurityUpdates  int                `json:"pending_security_updates,omitempty"`
	FirewallActive          bool               `json:"firewall_active"`
	FirewallBackendDetected string             `json:"firewall_backend_detected,omitempty"`
	UnexpectedSUIDCount     int                `json:"unexpected_suid_count,omitempty"`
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
	AllowedK8sNamespaces []string `json:"allowed_k8s_namespaces,omitempty"`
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
		for i, ns := range inv.Remediation.AllowedK8sNamespaces {
			if ContainsShellMetacharacters(ns) {
				return fmt.Errorf("%w in remediation.allowed_k8s_namespaces[%d]", ErrShellMetacharDetected, i)
			}
			if !reK8sName.MatchString(ns) {
				return fmt.Errorf("protocol: remediation.allowed_k8s_namespaces[%d]=%q invalid RFC 1123 label", i, ns)
			}
		}
	}
	if inv.Kubernetes != nil {
		if ContainsShellMetacharacters(inv.Kubernetes.ClusterName) {
			return fmt.Errorf("%w in kubernetes.cluster_name", ErrShellMetacharDetected)
		}
		if inv.Kubernetes.ClusterName == "" || inv.Kubernetes.NodeName == "" {
			return fmt.Errorf("protocol: kubernetes.cluster_name and kubernetes.node_name are required")
		}
		if ContainsShellMetacharacters(inv.Kubernetes.NodeName) {
			return fmt.Errorf("%w in kubernetes.node_name", ErrShellMetacharDetected)
		}
		if ContainsShellMetacharacters(inv.Kubernetes.K8sVersion) {
			return fmt.Errorf("%w in kubernetes.k8s_version", ErrShellMetacharDetected)
		}
		for i, pod := range inv.Kubernetes.Pods {
			if pod.Namespace == "" || pod.Name == "" {
				return fmt.Errorf("protocol: kubernetes.pods[%d] requires namespace and name", i)
			}
			if ContainsShellMetacharacters(pod.Namespace) || ContainsShellMetacharacters(pod.Name) {
				return fmt.Errorf("%w in kubernetes.pods[%d]", ErrShellMetacharDetected, i)
			}
		}
		for i, svc := range inv.Kubernetes.Services {
			if svc.Namespace == "" || svc.Name == "" {
				return fmt.Errorf("protocol: kubernetes.services[%d] requires namespace and name", i)
			}
			if ContainsShellMetacharacters(svc.Namespace) || ContainsShellMetacharacters(svc.Name) {
				return fmt.Errorf("%w in kubernetes.services[%d]", ErrShellMetacharDetected, i)
			}
		}
		for i, ing := range inv.Kubernetes.Ingresses {
			if ing.Namespace == "" || ing.Name == "" {
				return fmt.Errorf("protocol: kubernetes.ingresses[%d] requires namespace and name", i)
			}
			if ContainsShellMetacharacters(ing.Namespace) || ContainsShellMetacharacters(ing.Name) {
				return fmt.Errorf("%w in kubernetes.ingresses[%d]", ErrShellMetacharDetected, i)
			}
		}
	}
	if inv.Hardening != nil {
		if inv.Hardening.PendingSecurityUpdates < 0 {
			return fmt.Errorf("protocol: hardening.pending_security_updates cannot be negative")
		}
		if inv.Hardening.UnexpectedSUIDCount < 0 {
			return fmt.Errorf("protocol: hardening.unexpected_suid_count cannot be negative")
		}
		if ContainsShellMetacharacters(inv.Hardening.FirewallBackendDetected) {
			return fmt.Errorf("%w in hardening.firewall_backend_detected", ErrShellMetacharDetected)
		}
		if inv.Hardening.SSHConfig != nil {
			if ContainsShellMetacharacters(inv.Hardening.SSHConfig.PermitRootLogin) {
				return fmt.Errorf("%w in hardening.ssh_config.permit_root_login", ErrShellMetacharDetected)
			}
			if ContainsShellMetacharacters(inv.Hardening.SSHConfig.PasswordAuthentication) {
				return fmt.Errorf("%w in hardening.ssh_config.password_authentication", ErrShellMetacharDetected)
			}
		}
	}
	return nil
}
