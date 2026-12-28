package collector

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/tekdwn/Vauban/pkg/protocol"
)

// Default in-cluster Kubernetes ServiceAccount API paths.
const (
	DefaultKubeAPIServer = "https://kubernetes.default.svc"
	DefaultKubeTokenPath = "/var/run/secrets/kubernetes.io/serviceaccount/token"
	DefaultKubeCAPath    = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt"
	maxKubeResponseBytes = 8 << 20 // 8 MiB per API response
)

// KubeOptions configures optional read-only Kubernetes API posture collection via pure-Go net/http.
type KubeOptions struct {
	Enabled     bool
	ClusterName string
	APIServer   string
	TokenPath   string
	CAPath      string
	NodeName    string
	HTTPClient  *http.Client
	LogOut      io.Writer
}

type kubeVersionResp struct {
	GitVersion string `json:"gitVersion"`
}

type kubeOwnerRef struct {
	Kind       string `json:"kind"`
	Name       string `json:"name"`
	Controller *bool  `json:"controller,omitempty"`
}

type kubeSecurityContext struct {
	Privileged             *bool  `json:"privileged,omitempty"`
	RunAsUser              *int64 `json:"runAsUser,omitempty"`
	RunAsNonRoot           *bool  `json:"runAsNonRoot,omitempty"`
	ReadOnlyRootFilesystem *bool  `json:"readOnlyRootFilesystem,omitempty"`
}

type kubePodSecurityContext struct {
	RunAsUser    *int64 `json:"runAsUser,omitempty"`
	RunAsNonRoot *bool  `json:"runAsNonRoot,omitempty"`
}

type kubeContainer struct {
	Name            string               `json:"name"`
	Image           string               `json:"image"`
	SecurityContext *kubeSecurityContext `json:"securityContext,omitempty"`
}

type kubePodList struct {
	Items []kubePodItem `json:"items"`
}

type kubePodItem struct {
	Metadata struct {
		Name            string            `json:"name"`
		Namespace       string            `json:"namespace"`
		Labels          map[string]string `json:"labels,omitempty"`
		OwnerReferences []kubeOwnerRef    `json:"ownerReferences,omitempty"`
	} `json:"metadata"`
	Spec struct {
		NodeName           string                  `json:"nodeName,omitempty"`
		ServiceAccountName string                  `json:"serviceAccountName,omitempty"`
		ServiceAccount     string                  `json:"serviceAccount,omitempty"`
		HostNetwork        bool                    `json:"hostNetwork,omitempty"`
		HostPID            bool                    `json:"hostPID,omitempty"`
		SecurityContext    *kubePodSecurityContext `json:"securityContext,omitempty"`
		Containers         []kubeContainer         `json:"containers,omitempty"`
	} `json:"spec"`
	Status struct {
		Phase string `json:"phase,omitempty"`
	} `json:"status"`
}

type kubeServiceList struct {
	Items []kubeServiceItem `json:"items"`
}

type kubeServiceItem struct {
	Metadata struct {
		Name      string `json:"name"`
		Namespace string `json:"namespace"`
	} `json:"metadata"`
	Spec struct {
		Type        string   `json:"type,omitempty"`
		ExternalIPs []string `json:"externalIPs,omitempty"`
		Ports       []struct {
			Port     int `json:"port"`
			NodePort int `json:"nodePort,omitempty"`
		} `json:"ports,omitempty"`
	} `json:"spec"`
	Status struct {
		LoadBalancer struct {
			Ingress []struct {
				IP       string `json:"ip,omitempty"`
				Hostname string `json:"hostname,omitempty"`
			} `json:"ingress,omitempty"`
		} `json:"loadBalancer,omitempty"`
	} `json:"status"`
}

type kubeIngressList struct {
	Items []kubeIngressItem `json:"items"`
}

type kubeIngressItem struct {
	Metadata struct {
		Name      string `json:"name"`
		Namespace string `json:"namespace"`
	} `json:"metadata"`
	Spec struct {
		Rules []struct {
			Host string `json:"host,omitempty"`
		} `json:"rules,omitempty"`
		TLS []struct {
			Hosts      []string `json:"hosts,omitempty"`
			SecretName string   `json:"secretName,omitempty"`
		} `json:"tls,omitempty"`
	} `json:"spec"`
}

func (c *Collector) collectKubernetesPosture(ctx context.Context, fallbackHostname string) *protocol.KubernetesPosture {
	if c.kube == nil || !c.kube.Enabled {
		return nil
	}

	apiServer := strings.TrimRight(strings.TrimSpace(c.kube.APIServer), "/")
	if apiServer == "" {
		apiServer = DefaultKubeAPIServer
	}
	u, err := url.Parse(apiServer)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		c.logKubeWarn("invalid kubernetes api server URL %q", apiServer)
		return nil
	}

	client, token, err := c.buildKubeClient()
	if err != nil {
		c.logKubeWarn("kubernetes client setup failed: %v", err)
		return nil
	}

	clusterName := strings.TrimSpace(c.kube.ClusterName)
	if clusterName == "" || protocol.ContainsShellMetacharacters(clusterName) {
		clusterName = "default"
	}

	nodeFilter := strings.TrimSpace(c.kube.NodeName)
	if protocol.ContainsShellMetacharacters(nodeFilter) {
		nodeFilter = ""
	}
	reportedNode := nodeFilter
	if reportedNode == "" {
		if envNode := strings.TrimSpace(os.Getenv("MY_NODE_NAME")); envNode != "" && !protocol.ContainsShellMetacharacters(envNode) {
			reportedNode = envNode
		} else {
			reportedNode = fallbackHostname
		}
	}
	if reportedNode == "" || protocol.ContainsShellMetacharacters(reportedNode) {
		reportedNode = "localhost"
	}

	posture := &protocol.KubernetesPosture{
		ClusterName: clusterName,
		NodeName:    reportedNode,
	}

	// 1. GET /version
	var verResp kubeVersionResp
	if err := c.kubeGetJSON(ctx, client, apiServer+"/version", token, &verResp); err != nil {
		c.logKubeWarn("GET /version skipped: %v", err)
	} else if v := strings.TrimSpace(verResp.GitVersion); v != "" && !protocol.ContainsShellMetacharacters(v) {
		posture.K8sVersion = v
	}

	// 2. GET /api/v1/pods (optionally filtered to spec.nodeName=<NodeName>)
	podsURL := apiServer + "/api/v1/pods"
	if nodeFilter != "" {
		q := url.Values{}
		q.Set("fieldSelector", "spec.nodeName="+nodeFilter)
		podsURL += "?" + q.Encode()
	}
	var podList kubePodList
	if err := c.kubeGetJSON(ctx, client, podsURL, token, &podList); err != nil {
		c.logKubeWarn("GET /api/v1/pods skipped: %v", err)
	} else {
		posture.Pods = summarizeKubePods(podList.Items)
	}

	// 3. GET /api/v1/services
	var svcList kubeServiceList
	if err := c.kubeGetJSON(ctx, client, apiServer+"/api/v1/services", token, &svcList); err != nil {
		c.logKubeWarn("GET /api/v1/services skipped: %v", err)
	} else {
		posture.Services = summarizeKubeServices(svcList.Items)
	}

	// 4. GET /apis/networking.k8s.io/v1/ingresses
	var ingList kubeIngressList
	if err := c.kubeGetJSON(ctx, client, apiServer+"/apis/networking.k8s.io/v1/ingresses", token, &ingList); err != nil {
		c.logKubeWarn("GET /apis/networking.k8s.io/v1/ingresses skipped: %v", err)
	} else {
		posture.Ingresses = summarizeKubeIngresses(ingList.Items)
	}

	return posture
}

func (c *Collector) buildKubeClient() (*http.Client, string, error) {
	tokenPath := strings.TrimSpace(c.kube.TokenPath)
	if tokenPath == "" {
		tokenPath = DefaultKubeTokenPath
	}

	var token string
	if rawTok, ok := readBoundedFile(tokenPath, 64*1024); ok {
		token = strings.TrimSpace(string(rawTok))
	} else if c.kube.HTTPClient == nil || strings.TrimSpace(c.kube.TokenPath) != "" {
		return nil, "", fmt.Errorf("read serviceaccount token %q", tokenPath)
	}

	if c.kube.HTTPClient != nil {
		return c.kube.HTTPClient, token, nil
	}

	caPath := strings.TrimSpace(c.kube.CAPath)
	if caPath == "" {
		caPath = DefaultKubeCAPath
	}
	rawCA, ok := readBoundedFile(caPath, 1<<20)
	if !ok {
		return nil, "", fmt.Errorf("read kubernetes CA bundle %q", caPath)
	}
	pool, err := parseKubeCertPool(rawCA)
	if err != nil {
		return nil, "", fmt.Errorf("parse kubernetes CA bundle %q: %w", caPath, err)
	}

	tr := &http.Transport{
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
			RootCAs:    pool,
		},
		MaxIdleConnsPerHost: 2,
	}
	return &http.Client{
		Timeout:   10 * time.Second,
		Transport: tr,
	}, token, nil
}

func parseKubeCertPool(raw []byte) (*x509.CertPool, error) {
	pool := x509.NewCertPool()
	var added int
	rest := raw
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, err
		}
		pool.AddCert(cert)
		added++
	}
	if added == 0 {
		return nil, fmt.Errorf("no CERTIFICATE PEM blocks found")
	}
	return pool, nil
}

func (c *Collector) kubeGetJSON(ctx context.Context, client *http.Client, fullURL, token string, dst any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fullURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}

	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxKubeResponseBytes))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return json.Unmarshal(body, dst)
}

func (c *Collector) logKubeWarn(format string, args ...any) {
	if c.kube != nil && c.kube.LogOut != nil {
		fmt.Fprintf(c.kube.LogOut, "starfort/collector k8s warning: "+format+"\n", args...)
	}
}

func summarizeKubePods(items []kubePodItem) []protocol.K8sPodSummary {
	var out []protocol.K8sPodSummary
	for _, item := range items {
		ns := strings.TrimSpace(item.Metadata.Namespace)
		name := strings.TrimSpace(item.Metadata.Name)
		if ns == "" || name == "" || protocol.ContainsShellMetacharacters(ns) || protocol.ContainsShellMetacharacters(name) {
			continue
		}

		sa := strings.TrimSpace(item.Spec.ServiceAccountName)
		if sa == "" {
			sa = strings.TrimSpace(item.Spec.ServiceAccount)
		}
		if protocol.ContainsShellMetacharacters(sa) {
			sa = ""
		}

		wKind, wName := resolvePodWorkloadOwner(item.Metadata.OwnerReferences, item.Metadata.Labels)
		if protocol.ContainsShellMetacharacters(wKind) || protocol.ContainsShellMetacharacters(wName) {
			wKind, wName = "", ""
		}

		var primaryImage string
		if len(item.Spec.Containers) > 0 {
			img := strings.TrimSpace(item.Spec.Containers[0].Image)
			if !protocol.ContainsShellMetacharacters(img) {
				primaryImage = img
			}
		}

		privileged, runAsRoot, readOnlyRootFS := evaluatePodSecurityPosture(item.Spec.SecurityContext, item.Spec.Containers)

		nodeName := strings.TrimSpace(item.Spec.NodeName)
		if protocol.ContainsShellMetacharacters(nodeName) {
			nodeName = ""
		}
		phase := strings.TrimSpace(item.Status.Phase)
		if protocol.ContainsShellMetacharacters(phase) {
			phase = ""
		}

		out = append(out, protocol.K8sPodSummary{
			Namespace:      ns,
			Name:           name,
			NodeName:       nodeName,
			Phase:          phase,
			ServiceAccount: sa,
			WorkloadKind:   wKind,
			WorkloadName:   wName,
			Image:          primaryImage,
			Privileged:     privileged,
			HostNetwork:    item.Spec.HostNetwork,
			HostPID:        item.Spec.HostPID,
			RunAsRoot:      runAsRoot,
			ReadOnlyRootFS: readOnlyRootFS,
		})
	}
	return out
}

func resolvePodWorkloadOwner(refs []kubeOwnerRef, labels map[string]string) (string, string) {
	if len(refs) == 0 {
		return "", ""
	}
	chosen := refs[0]
	for _, r := range refs {
		if r.Controller != nil && *r.Controller {
			chosen = r
			break
		}
	}
	kind := strings.TrimSpace(chosen.Kind)
	name := strings.TrimSpace(chosen.Name)
	if kind == "ReplicaSet" && name != "" {
		if hash := strings.TrimSpace(labels["pod-template-hash"]); hash != "" && strings.HasSuffix(name, "-"+hash) {
			if deployName := strings.TrimSuffix(name, "-"+hash); deployName != "" {
				return "Deployment", deployName
			}
		}
		if deployName, ok := inferDeploymentFromReplicaSet(name); ok {
			return "Deployment", deployName
		}
	}
	return kind, name
}

func inferDeploymentFromReplicaSet(rsName string) (string, bool) {
	idx := strings.LastIndexByte(rsName, '-')
	if idx <= 0 {
		return "", false
	}
	prefix := rsName[:idx]
	suffix := rsName[idx+1:]
	if len(suffix) < 5 || len(suffix) > 16 {
		return "", false
	}
	hasDigit := false
	for i := 0; i < len(suffix); i++ {
		ch := suffix[i]
		switch {
		case ch >= '0' && ch <= '9':
			hasDigit = true
		case ch >= 'a' && ch <= 'z':
		default:
			return "", false
		}
	}
	if !hasDigit {
		return "", false
	}
	return prefix, true
}

func evaluatePodSecurityPosture(podSC *kubePodSecurityContext, containers []kubeContainer) (privileged, runAsRoot, readOnlyRootFS bool) {
	var podRunAsUser *int64
	var podRunAsNonRoot *bool
	if podSC != nil {
		podRunAsUser = podSC.RunAsUser
		podRunAsNonRoot = podSC.RunAsNonRoot
	}

	if len(containers) == 0 {
		if (podRunAsUser != nil && *podRunAsUser == 0) || (podRunAsUser == nil && podRunAsNonRoot != nil && !*podRunAsNonRoot) {
			runAsRoot = true
		}
		return false, runAsRoot, false
	}

	allReadOnly := true
	for _, ctr := range containers {
		effRunAsUser := podRunAsUser
		effRunAsNonRoot := podRunAsNonRoot
		var ctrReadOnly bool

		if ctr.SecurityContext != nil {
			if ctr.SecurityContext.Privileged != nil && *ctr.SecurityContext.Privileged {
				privileged = true
			}
			if ctr.SecurityContext.RunAsUser != nil {
				effRunAsUser = ctr.SecurityContext.RunAsUser
			}
			if ctr.SecurityContext.RunAsNonRoot != nil {
				effRunAsNonRoot = ctr.SecurityContext.RunAsNonRoot
			}
			if ctr.SecurityContext.ReadOnlyRootFilesystem != nil && *ctr.SecurityContext.ReadOnlyRootFilesystem {
				ctrReadOnly = true
			}
		}

		if (effRunAsUser != nil && *effRunAsUser == 0) || (effRunAsUser == nil && effRunAsNonRoot != nil && !*effRunAsNonRoot) {
			runAsRoot = true
		}
		if !ctrReadOnly {
			allReadOnly = false
		}
	}
	return privileged, runAsRoot, allReadOnly
}

func summarizeKubeServices(items []kubeServiceItem) []protocol.K8sServiceExposure {
	var out []protocol.K8sServiceExposure
	for _, item := range items {
		ns := strings.TrimSpace(item.Metadata.Namespace)
		name := strings.TrimSpace(item.Metadata.Name)
		if ns == "" || name == "" || protocol.ContainsShellMetacharacters(ns) || protocol.ContainsShellMetacharacters(name) {
			continue
		}

		svcType := strings.TrimSpace(item.Spec.Type)
		if svcType == "" {
			svcType = "ClusterIP"
		}
		if protocol.ContainsShellMetacharacters(svcType) {
			continue
		}

		var extIPs []string
		seenExt := make(map[string]struct{})
		for _, ip := range item.Spec.ExternalIPs {
			ip = strings.TrimSpace(ip)
			if ip != "" && !protocol.ContainsShellMetacharacters(ip) {
				if _, dup := seenExt[ip]; !dup {
					seenExt[ip] = struct{}{}
					extIPs = append(extIPs, ip)
				}
			}
		}
		for _, lb := range item.Status.LoadBalancer.Ingress {
			val := strings.TrimSpace(lb.IP)
			if val == "" {
				val = strings.TrimSpace(lb.Hostname)
			}
			if val != "" && !protocol.ContainsShellMetacharacters(val) {
				if _, dup := seenExt[val]; !dup {
					seenExt[val] = struct{}{}
					extIPs = append(extIPs, val)
				}
			}
		}

		isExposed := svcType == "NodePort" || svcType == "LoadBalancer" || len(extIPs) > 0
		if !isExposed {
			continue
		}

		var ports, nodePorts []uint16
		for _, p := range item.Spec.Ports {
			if p.Port >= 1 && p.Port <= 65535 {
				ports = append(ports, uint16(p.Port))
			}
			if p.NodePort >= 1 && p.NodePort <= 65535 {
				nodePorts = append(nodePorts, uint16(p.NodePort))
			}
		}

		out = append(out, protocol.K8sServiceExposure{
			Namespace:   ns,
			Name:        name,
			Type:        svcType,
			Ports:       ports,
			NodePorts:   nodePorts,
			ExternalIPs: extIPs,
		})
	}
	return out
}

func summarizeKubeIngresses(items []kubeIngressItem) []protocol.K8sIngressExposure {
	var out []protocol.K8sIngressExposure
	for _, item := range items {
		ns := strings.TrimSpace(item.Metadata.Namespace)
		name := strings.TrimSpace(item.Metadata.Name)
		if ns == "" || name == "" || protocol.ContainsShellMetacharacters(ns) || protocol.ContainsShellMetacharacters(name) {
			continue
		}

		var hosts []string
		seenHosts := make(map[string]struct{})
		for _, rule := range item.Spec.Rules {
			h := strings.ToLower(strings.TrimSpace(rule.Host))
			if h != "" && !protocol.ContainsShellMetacharacters(h) {
				if _, dup := seenHosts[h]; !dup {
					seenHosts[h] = struct{}{}
					hosts = append(hosts, h)
				}
			}
		}

		var tlsHosts []string
		seenTLS := make(map[string]struct{})
		for _, tlsEntry := range item.Spec.TLS {
			for _, rawH := range tlsEntry.Hosts {
				h := strings.ToLower(strings.TrimSpace(rawH))
				if h != "" && !protocol.ContainsShellMetacharacters(h) {
					if _, dup := seenTLS[h]; !dup {
						seenTLS[h] = struct{}{}
						tlsHosts = append(tlsHosts, h)
					}
				}
			}
		}

		hasTLS := computeIngressHasTLS(len(item.Spec.TLS), hosts, tlsHosts)

		out = append(out, protocol.K8sIngressExposure{
			Namespace: ns,
			Name:      name,
			Hosts:     hosts,
			TLSHosts:  tlsHosts,
			HasTLS:    hasTLS,
		})
	}
	return out
}

func computeIngressHasTLS(tlsEntryCount int, hosts, tlsHosts []string) bool {
	if tlsEntryCount == 0 {
		return false
	}
	if len(hosts) == 0 || len(tlsHosts) == 0 {
		return true
	}
	for _, h := range hosts {
		if !hostCoveredByTLS(h, tlsHosts) {
			return false
		}
	}
	return true
}

func hostCoveredByTLS(host string, tlsHosts []string) bool {
	for _, th := range tlsHosts {
		if strings.EqualFold(host, th) {
			return true
		}
		if strings.HasPrefix(th, "*.") {
			suffix := th[1:] // ".example.com"
			if strings.HasSuffix(host, suffix) && len(host) > len(suffix) && !strings.Contains(host[:len(host)-len(suffix)], ".") {
				return true
			}
		}
	}
	return false
}
