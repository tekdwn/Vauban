package executor

import (
	"bytes"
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
	"slices"
	"strings"
	"time"

	"github.com/tekdwn/Vauban/pkg/protocol"
)

// Default in-cluster Kubernetes ServiceAccount API paths for pure-Go Blue remediations.
const (
	DefaultKubeAPIServer = "https://kubernetes.default.svc"
	DefaultKubeTokenPath = "/var/run/secrets/kubernetes.io/serviceaccount/token"
	DefaultKubeCAPath    = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt"
	maxKubeRespBytes     = 2 << 20
)

// KubeConfig configures pure-Go net/http Kubernetes API remediation execution (zero shell, zero kubectl).
type KubeConfig struct {
	APIServer         string
	TokenPath         string
	CAPath            string
	AllowedNamespaces []string
	HTTPClient        *http.Client
}

// WithKubeConfig configures optional Kubernetes API credentials, target server, and client overrides.
func WithKubeConfig(cfg KubeConfig) Option {
	return func(e *Executor) {
		e.kubeCfg = KubeConfig{
			APIServer:         cfg.APIServer,
			TokenPath:         cfg.TokenPath,
			CAPath:            cfg.CAPath,
			AllowedNamespaces: slices.Clone(cfg.AllowedNamespaces),
			HTTPClient:        cfg.HTTPClient,
		}
	}
}

func isK8sAction(action protocol.ActionType) bool {
	switch action {
	case protocol.ActionK8sRolloutRestart, protocol.ActionK8sScaleWorkload, protocol.ActionK8sApplyNetworkPolicy:
		return true
	default:
		return false
	}
}

func (e *Executor) isK8sNamespaceAllowlisted(ns string) bool {
	if ns == "" {
		return false
	}
	return slices.Contains(e.allowlist.AllowedK8sNamespaces, ns) ||
		slices.Contains(e.kubeCfg.AllowedNamespaces, ns)
}

func k8sWorkloadResource(kind protocol.K8sWorkloadKind) (string, error) {
	switch kind {
	case protocol.K8sKindDeployment:
		return "deployments", nil
	case protocol.K8sKindDaemonSet:
		return "daemonsets", nil
	case protocol.K8sKindStatefulSet:
		return "statefulsets", nil
	default:
		return "", fmt.Errorf("%w: unsupported kubernetes workload kind %q", protocol.ErrInvalidActionParams, kind)
	}
}

type k8sRolloutRestartPatch struct {
	Spec struct {
		Template struct {
			Metadata struct {
				Annotations map[string]string `json:"annotations"`
			} `json:"metadata"`
		} `json:"template"`
	} `json:"spec"`
}

type k8sScalePatch struct {
	Spec struct {
		Replicas int `json:"replicas"`
	} `json:"spec"`
}

type k8sNetworkPolicyManifest struct {
	APIVersion string                   `json:"apiVersion"`
	Kind       string                   `json:"kind"`
	Metadata   k8sNetworkPolicyMetadata `json:"metadata"`
	Spec       k8sNetworkPolicySpec     `json:"spec"`
}

type k8sNetworkPolicyMetadata struct {
	Name            string `json:"name"`
	Namespace       string `json:"namespace"`
	ResourceVersion string `json:"resourceVersion,omitempty"`
}

type k8sNetworkPolicySpec struct {
	PodSelector k8sLabelSelector `json:"podSelector"`
	PolicyTypes []string         `json:"policyTypes"`
	Ingress     json.RawMessage  `json:"ingress,omitempty"`
	Egress      json.RawMessage  `json:"egress,omitempty"`
}

type k8sLabelSelector struct {
	MatchLabels map[string]string `json:"matchLabels"`
}

func (e *Executor) executeK8sTask(ctx context.Context, task protocol.SignedRemediationTask) (string, error) {
	if e.readOnly {
		return "", ErrReadOnlyMode
	}
	if err := task.Parameters.ValidateFor(task.Action); err != nil {
		return "", err
	}

	var targetNS string
	switch task.Action {
	case protocol.ActionK8sRolloutRestart:
		targetNS = task.Parameters.K8sRolloutRestart.Namespace
	case protocol.ActionK8sScaleWorkload:
		targetNS = task.Parameters.K8sScaleWorkload.Namespace
	case protocol.ActionK8sApplyNetworkPolicy:
		targetNS = task.Parameters.K8sApplyNetworkPolicy.Namespace
	default:
		return "", fmt.Errorf("%w: %q", protocol.ErrInvalidActionType, task.Action)
	}

	if !e.isK8sNamespaceAllowlisted(targetNS) {
		return "", fmt.Errorf("%w: kubernetes namespace %q not in allowed_k8s_namespaces", ErrNotAllowlisted, targetNS)
	}

	apiServer := strings.TrimRight(strings.TrimSpace(e.kubeCfg.APIServer), "/")
	if apiServer == "" {
		apiServer = DefaultKubeAPIServer
	}
	u, err := url.Parse(apiServer)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return "", fmt.Errorf("starfort/executor: invalid kubernetes api server URL %q", apiServer)
	}

	client, token, err := e.buildKubeHTTPClient()
	if err != nil {
		return "", fmt.Errorf("starfort/executor: kubernetes API client setup: %w", err)
	}

	switch task.Action {
	case protocol.ActionK8sRolloutRestart:
		p := task.Parameters.K8sRolloutRestart
		resName, err := k8sWorkloadResource(p.Kind)
		if err != nil {
			return "", err
		}
		var patch k8sRolloutRestartPatch
		patch.Spec.Template.Metadata.Annotations = map[string]string{
			"kubectl.kubernetes.io/restartedAt": e.nowFn().UTC().Format(time.RFC3339),
		}
		path := fmt.Sprintf("/apis/apps/v1/namespaces/%s/%s/%s",
			url.PathEscape(p.Namespace), resName, url.PathEscape(p.Name))
		if _, status, err := e.doKubeRequest(ctx, client, http.MethodPatch, apiServer+path, "application/strategic-merge-patch+json", token, patch); err != nil {
			return "", fmt.Errorf("starfort/executor: rollout restart %s %s/%s failed (HTTP %d): %w", p.Kind, p.Namespace, p.Name, status, err)
		}
		return fmt.Sprintf("triggered rollout restart of %s %s/%s", p.Kind, p.Namespace, p.Name), nil

	case protocol.ActionK8sScaleWorkload:
		p := task.Parameters.K8sScaleWorkload
		resName, err := k8sWorkloadResource(p.Kind)
		if err != nil {
			return "", err
		}
		var patch k8sScalePatch
		patch.Spec.Replicas = p.Replicas
		path := fmt.Sprintf("/apis/apps/v1/namespaces/%s/%s/%s/scale",
			url.PathEscape(p.Namespace), resName, url.PathEscape(p.Name))
		if _, status, err := e.doKubeRequest(ctx, client, http.MethodPatch, apiServer+path, "application/merge-patch+json", token, patch); err != nil {
			return "", fmt.Errorf("starfort/executor: scale %s %s/%s to %d failed (HTTP %d): %w", p.Kind, p.Namespace, p.Name, p.Replicas, status, err)
		}
		return fmt.Sprintf("scaled %s %s/%s to %d replicas", p.Kind, p.Namespace, p.Name, p.Replicas), nil

	case protocol.ActionK8sApplyNetworkPolicy:
		p := task.Parameters.K8sApplyNetworkPolicy
		manifest := buildDefaultDenyNetworkPolicy(p)
		collectionPath := fmt.Sprintf("/apis/networking.k8s.io/v1/namespaces/%s/networkpolicies",
			url.PathEscape(p.Namespace))
		_, status, err := e.doKubeRequest(ctx, client, http.MethodPost, apiServer+collectionPath, "application/json", token, manifest)
		if err != nil {
			if status != http.StatusConflict {
				return "", fmt.Errorf("starfort/executor: create NetworkPolicy %s/%s failed (HTTP %d): %w", p.Namespace, p.PolicyName, status, err)
			}
			itemPath := collectionPath + "/" + url.PathEscape(p.PolicyName)
			_, putStatus, putErr := e.doKubeRequest(ctx, client, http.MethodPut, apiServer+itemPath, "application/json", token, manifest)
			if putErr != nil && (putStatus == http.StatusConflict || putStatus == http.StatusUnprocessableEntity) && strings.Contains(putErr.Error(), "resourceVersion") {
				if rv, rvErr := e.fetchKubeResourceVersion(ctx, client, apiServer+itemPath, token); rvErr == nil && rv != "" {
					manifest.Metadata.ResourceVersion = rv
					_, putStatus, putErr = e.doKubeRequest(ctx, client, http.MethodPut, apiServer+itemPath, "application/json", token, manifest)
				}
			}
			if putErr != nil {
				return "", fmt.Errorf("starfort/executor: replace NetworkPolicy %s/%s failed (HTTP %d): %w", p.Namespace, p.PolicyName, putStatus, putErr)
			}
		}
		return fmt.Sprintf("applied NetworkPolicy %s/%s on %s=%s", p.Namespace, p.PolicyName, p.PodSelectorKey, p.PodSelectorValue), nil

	default:
		return "", fmt.Errorf("%w: %q", protocol.ErrInvalidActionType, task.Action)
	}
}

func buildDefaultDenyNetworkPolicy(p *protocol.K8sApplyNetworkPolicyParams) k8sNetworkPolicyManifest {
	var policyTypes []string
	var ingressRaw, egressRaw json.RawMessage
	if p.DenyIngress {
		policyTypes = append(policyTypes, "Ingress")
		ingressRaw = json.RawMessage("[]")
	}
	if p.DenyEgress {
		policyTypes = append(policyTypes, "Egress")
		egressRaw = json.RawMessage("[]")
	}
	return k8sNetworkPolicyManifest{
		APIVersion: "networking.k8s.io/v1",
		Kind:       "NetworkPolicy",
		Metadata: k8sNetworkPolicyMetadata{
			Name:      p.PolicyName,
			Namespace: p.Namespace,
		},
		Spec: k8sNetworkPolicySpec{
			PodSelector: k8sLabelSelector{
				MatchLabels: map[string]string{
					p.PodSelectorKey: p.PodSelectorValue,
				},
			},
			PolicyTypes: policyTypes,
			Ingress:     ingressRaw,
			Egress:      egressRaw,
		},
	}
}

func (e *Executor) fetchKubeResourceVersion(ctx context.Context, client *http.Client, fullURL, token string) (string, error) {
	body, _, err := e.doKubeRequest(ctx, client, http.MethodGet, fullURL, "", token, nil)
	if err != nil {
		return "", err
	}
	var obj struct {
		Metadata struct {
			ResourceVersion string `json:"resourceVersion"`
		} `json:"metadata"`
	}
	if err := json.Unmarshal(body, &obj); err != nil {
		return "", err
	}
	return strings.TrimSpace(obj.Metadata.ResourceVersion), nil
}

func (e *Executor) buildKubeHTTPClient() (*http.Client, string, error) {
	tokenPath := strings.TrimSpace(e.kubeCfg.TokenPath)
	if tokenPath == "" {
		tokenPath = DefaultKubeTokenPath
	}

	var token string
	rawTok, tokErr := readKubeFileBounded(tokenPath, 64*1024)
	if tokErr == nil {
		token = strings.TrimSpace(string(rawTok))
	} else if e.kubeCfg.HTTPClient == nil || strings.TrimSpace(e.kubeCfg.TokenPath) != "" {
		return nil, "", fmt.Errorf("read serviceaccount token %q: %w", tokenPath, tokErr)
	}

	if e.kubeCfg.HTTPClient != nil {
		return e.kubeCfg.HTTPClient, token, nil
	}

	caPath := strings.TrimSpace(e.kubeCfg.CAPath)
	if caPath == "" {
		caPath = DefaultKubeCAPath
	}
	rawCA, err := readKubeFileBounded(caPath, 1<<20)
	if err != nil {
		return nil, "", fmt.Errorf("read kubernetes CA bundle %q: %w", caPath, err)
	}
	pool := x509.NewCertPool()
	var added int
	rest := rawCA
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
			return nil, "", fmt.Errorf("parse kubernetes CA cert in %q: %w", caPath, err)
		}
		pool.AddCert(cert)
		added++
	}
	if added == 0 {
		return nil, "", fmt.Errorf("no CERTIFICATE PEM blocks in %q", caPath)
	}

	tr := &http.Transport{
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
			RootCAs:    pool,
		},
		MaxIdleConnsPerHost: 2,
	}
	return &http.Client{
		Timeout:   e.cmdTimeout,
		Transport: tr,
	}, token, nil
}

func (e *Executor) doKubeRequest(
	ctx context.Context,
	client *http.Client,
	method, fullURL, contentType, token string,
	payload any,
) ([]byte, int, error) {
	var bodyReader io.Reader
	if payload != nil {
		raw, err := json.Marshal(payload)
		if err != nil {
			return nil, 0, fmt.Errorf("marshal kubernetes payload: %w", err)
		}
		bodyReader = bytes.NewReader(raw)
	}

	req, err := http.NewRequestWithContext(ctx, method, fullURL, bodyReader)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Accept", "application/json")
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, sanitizeKubeHTTPError(err.Error())
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, maxKubeRespBytes))
	if err != nil {
		return nil, resp.StatusCode, sanitizeKubeHTTPError(err.Error())
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg := sanitizeKubeResponseText(respBytes)
		if msg == "" {
			msg = http.StatusText(resp.StatusCode)
		}
		return respBytes, resp.StatusCode, fmt.Errorf("%s", msg)
	}
	return respBytes, resp.StatusCode, nil
}

func sanitizeKubeHTTPError(msg string) error {
	return fmt.Errorf("%s", sanitizeKubeResponseText([]byte(msg)))
}

func sanitizeKubeResponseText(raw []byte) string {
	if len(raw) == 0 {
		return ""
	}
	var b strings.Builder
	prevSpace := false
	for _, r := range strings.TrimSpace(string(raw)) {
		switch {
		case r == '\n' || r == '\r' || r == '\t' || r == ' ':
			if !prevSpace {
				b.WriteByte(' ')
				prevSpace = true
			}
		case r >= 0x20 && r != 0x7f && (r < 0x80 || r > 0x9f):
			b.WriteRune(r)
			prevSpace = false
		}
		if b.Len() >= 256 {
			break
		}
	}
	return strings.TrimSpace(b.String())
}

func readKubeFileBounded(path string, maxBytes int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, maxBytes))
}
