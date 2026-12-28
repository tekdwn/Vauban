package executor

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tekdwn/Vauban/internal/starfort/config"
	"github.com/tekdwn/Vauban/pkg/crypto"
	"github.com/tekdwn/Vauban/pkg/protocol"
)

type recordedKubeRequest struct {
	Method      string
	Path        string
	ContentType string
	Auth        string
	Body        string
}

func TestExecutorKubernetesActionsAllowlistAndReadOnly(t *testing.T) {
	adminPub, adminPriv, err := crypto.GenerateEd25519KeyPair()
	if err != nil {
		t.Fatalf("GenerateEd25519KeyPair: %v", err)
	}
	fixedNow := time.Date(2026, 12, 28, 2, 15, 0, 0, time.UTC)
	const saToken = "k8s-exec-sa-bearer-token"

	var mu sync.Mutex
	var reqs []recordedKubeRequest
	conflictOnNextPost := false
	failWithControlChars := false

	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rawBody, _ := io.ReadAll(r.Body)
		_ = r.Body.Close()

		mu.Lock()
		reqs = append(reqs, recordedKubeRequest{
			Method:      r.Method,
			Path:        r.URL.Path,
			ContentType: r.Header.Get("Content-Type"),
			Auth:        r.Header.Get("Authorization"),
			Body:        string(rawBody),
		})
		shouldConflict := conflictOnNextPost && r.Method == http.MethodPost
		if shouldConflict {
			conflictOnNextPost = false
		}
		shouldFail := failWithControlChars
		mu.Unlock()

		if r.Header.Get("Authorization") != "Bearer "+saToken {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if shouldFail {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte("forbidden\x1b[31mANSI\x07\n" + strings.Repeat("X", 400)))
			return
		}
		if shouldConflict {
			w.WriteHeader(http.StatusConflict)
			_, _ = w.Write([]byte(`{"reason":"AlreadyExists","code":409}`))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"Success"}`))
	}))
	defer ts.Close()

	tmp := t.TempDir()
	caPath := filepath.Join(tmp, "ca.crt")
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ts.Certificate().Raw})
	if err := os.WriteFile(caPath, caPEM, 0o644); err != nil {
		t.Fatalf("write ca.crt: %v", err)
	}
	tokenPath := filepath.Join(tmp, "token")
	if err := os.WriteFile(tokenPath, []byte(saToken+"\n"), 0o600); err != nil {
		t.Fatalf("write token: %v", err)
	}

	sign := func(t *testing.T, id string, action protocol.ActionType, params protocol.ActionParameters) protocol.SignedRemediationTask {
		t.Helper()
		tk := protocol.SignedRemediationTask{
			TaskID:        id,
			TargetAgentID: "starfort-k8s-01",
			Action:        action,
			Parameters:    params,
			IssuedAt:      fixedNow.Add(-5 * time.Second),
			ExpiresAt:     fixedNow.Add(10 * time.Minute),
		}
		if err := crypto.SignRemediationTask(adminPriv, &tk); err != nil {
			t.Fatalf("SignRemediationTask(%s): %v", id, err)
		}
		return tk
	}

	kubeCfg := KubeConfig{
		APIServer: ts.URL,
		TokenPath: tokenPath,
		CAPath:    caPath,
	}

	// 1. Read-only mode must reject K8s remediation before any HTTP call.
	execRO, err := New(
		"starfort-k8s-01",
		adminPub,
		true,
		config.RemediationAllowlist{AllowedK8sNamespaces: []string{"apps"}},
		WithClock(func() time.Time { return fixedNow }),
		WithKubeConfig(kubeCfg),
	)
	if err != nil {
		t.Fatalf("executor.New(RO): %v", err)
	}
	roTask := sign(t, "task-k8s-ro-1", protocol.ActionK8sRolloutRestart, protocol.ActionParameters{
		K8sRolloutRestart: &protocol.K8sRolloutRestartParams{
			Namespace: "apps",
			Kind:      protocol.K8sKindDeployment,
			Name:      "payments-api",
		},
	})
	if _, err := execRO.ExecuteTask(context.Background(), roTask); !errors.Is(err, ErrReadOnlyMode) {
		t.Fatalf("expected ErrReadOnlyMode, got %v", err)
	}
	if len(reqs) != 0 {
		t.Fatalf("expected 0 HTTP requests in read-only mode, got %d", len(reqs))
	}

	// 2. Empty AllowedK8sNamespaces must reject all namespaces.
	execEmptyNS, err := New(
		"starfort-k8s-01",
		adminPub,
		false,
		config.RemediationAllowlist{},
		WithClock(func() time.Time { return fixedNow }),
		WithKubeConfig(kubeCfg),
	)
	if err != nil {
		t.Fatalf("executor.New(emptyNS): %v", err)
	}
	if _, err := execEmptyNS.ExecuteTask(context.Background(), roTask); !errors.Is(err, ErrNotAllowlisted) {
		t.Fatalf("expected ErrNotAllowlisted when allowed_k8s_namespaces is empty, got %v", err)
	}
	if len(reqs) != 0 {
		t.Fatalf("expected 0 HTTP requests when namespace list is empty")
	}

	// 3. Remediation-enabled executor with allowlisted namespace "apps".
	execRW, err := New(
		"starfort-k8s-01",
		adminPub,
		false,
		config.RemediationAllowlist{AllowedK8sNamespaces: []string{"apps"}},
		WithClock(func() time.Time { return fixedNow }),
		WithNonceStateFile(filepath.Join(tmp, "nonces.json")),
		WithKubeConfig(kubeCfg),
	)
	if err != nil {
		t.Fatalf("executor.New(RW): %v", err)
	}

	// Non-allowlisted namespace ("kube-system") must be rejected with 0 HTTP calls.
	denyNSTask := sign(t, "task-k8s-deny-ns", protocol.ActionK8sRolloutRestart, protocol.ActionParameters{
		K8sRolloutRestart: &protocol.K8sRolloutRestartParams{
			Namespace: "kube-system",
			Kind:      protocol.K8sKindDaemonSet,
			Name:      "kube-proxy",
		},
	})
	if _, err := execRW.ExecuteTask(context.Background(), denyNSTask); !errors.Is(err, ErrNotAllowlisted) {
		t.Fatalf("expected ErrNotAllowlisted for kube-system, got %v", err)
	}
	if len(reqs) != 0 {
		t.Fatalf("expected 0 HTTP requests on namespace rejection")
	}

	// 4. ACTION_K8S_ROLLOUT_RESTART (Deployment & DaemonSet).
	restartTask := sign(t, "task-k8s-restart-1", protocol.ActionK8sRolloutRestart, protocol.ActionParameters{
		K8sRolloutRestart: &protocol.K8sRolloutRestartParams{
			Namespace: "apps",
			Kind:      protocol.K8sKindDeployment,
			Name:      "payments-api",
		},
	})
	if _, err := execRW.ExecuteTask(context.Background(), restartTask); err != nil {
		t.Fatalf("ExecuteTask(rollout restart): %v", err)
	}
	if len(reqs) != 1 {
		t.Fatalf("expected 1 request, got %d", len(reqs))
	}
	r0 := reqs[0]
	if r0.Method != http.MethodPatch ||
		r0.Path != "/apis/apps/v1/namespaces/apps/deployments/payments-api" ||
		r0.ContentType != "application/strategic-merge-patch+json" {
		t.Fatalf("unexpected rollout restart HTTP request: %+v", r0)
	}
	var parsedRestart k8sRolloutRestartPatch
	if err := json.Unmarshal([]byte(r0.Body), &parsedRestart); err != nil {
		t.Fatalf("unmarshal restart patch: %v", err)
	}
	if got := parsedRestart.Spec.Template.Metadata.Annotations["kubectl.kubernetes.io/restartedAt"]; got != fixedNow.Format(time.RFC3339) {
		t.Fatalf("restartedAt = %q, want %q", got, fixedNow.Format(time.RFC3339))
	}

	// 5. ACTION_K8S_SCALE_WORKLOAD (StatefulSet -> 0 replicas).
	scaleTask := sign(t, "task-k8s-scale-1", protocol.ActionK8sScaleWorkload, protocol.ActionParameters{
		K8sScaleWorkload: &protocol.K8sScaleWorkloadParams{
			Namespace: "apps",
			Kind:      protocol.K8sKindStatefulSet,
			Name:      "worker-queue",
			Replicas:  0,
		},
	})
	if _, err := execRW.ExecuteTask(context.Background(), scaleTask); err != nil {
		t.Fatalf("ExecuteTask(scale workload): %v", err)
	}
	if len(reqs) != 2 {
		t.Fatalf("expected 2 requests, got %d", len(reqs))
	}
	r1 := reqs[1]
	if r1.Method != http.MethodPatch ||
		r1.Path != "/apis/apps/v1/namespaces/apps/statefulsets/worker-queue/scale" ||
		r1.ContentType != "application/merge-patch+json" ||
		strings.TrimSpace(r1.Body) != `{"spec":{"replicas":0}}` {
		t.Fatalf("unexpected scale workload HTTP request: %+v", r1)
	}

	// 6. ACTION_K8S_APPLY_NETWORK_POLICY: POST success with both DenyIngress and DenyEgress.
	npCreateTask := sign(t, "task-k8s-netpol-create", protocol.ActionK8sApplyNetworkPolicy, protocol.ActionParameters{
		K8sApplyNetworkPolicy: &protocol.K8sApplyNetworkPolicyParams{
			Namespace:        "apps",
			PolicyName:       "quarantine-payments",
			PodSelectorKey:   "app.kubernetes.io/name",
			PodSelectorValue: "payments-api",
			DenyIngress:      true,
			DenyEgress:       true,
		},
	})
	if _, err := execRW.ExecuteTask(context.Background(), npCreateTask); err != nil {
		t.Fatalf("ExecuteTask(apply network policy POST): %v", err)
	}
	if len(reqs) != 3 {
		t.Fatalf("expected 3 requests, got %d", len(reqs))
	}
	r2 := reqs[2]
	if r2.Method != http.MethodPost ||
		r2.Path != "/apis/networking.k8s.io/v1/namespaces/apps/networkpolicies" ||
		r2.ContentType != "application/json" {
		t.Fatalf("unexpected NetworkPolicy POST request: %+v", r2)
	}
	if !strings.Contains(r2.Body, `"policyTypes":["Ingress","Egress"]`) ||
		!strings.Contains(r2.Body, `"ingress":[]`) ||
		!strings.Contains(r2.Body, `"egress":[]`) ||
		!strings.Contains(r2.Body, `"matchLabels":{"app.kubernetes.io/name":"payments-api"}`) {
		t.Fatalf("unexpected NetworkPolicy POST JSON body: %s", r2.Body)
	}

	// 7. ACTION_K8S_APPLY_NETWORK_POLICY: 409 Conflict on POST falls back to PUT replace (DenyIngress only).
	mu.Lock()
	conflictOnNextPost = true
	mu.Unlock()

	npReplaceTask := sign(t, "task-k8s-netpol-replace", protocol.ActionK8sApplyNetworkPolicy, protocol.ActionParameters{
		K8sApplyNetworkPolicy: &protocol.K8sApplyNetworkPolicyParams{
			Namespace:        "apps",
			PolicyName:       "quarantine-payments",
			PodSelectorKey:   "app",
			PodSelectorValue: "payments",
			DenyIngress:      true,
			DenyEgress:       false,
		},
	})
	if _, err := execRW.ExecuteTask(context.Background(), npReplaceTask); err != nil {
		t.Fatalf("ExecuteTask(apply network policy 409->PUT): %v", err)
	}
	if len(reqs) != 5 {
		t.Fatalf("expected POST + PUT (total 5 requests), got %d", len(reqs))
	}
	rPut := reqs[4]
	if rPut.Method != http.MethodPut ||
		rPut.Path != "/apis/networking.k8s.io/v1/namespaces/apps/networkpolicies/quarantine-payments" ||
		rPut.ContentType != "application/json" {
		t.Fatalf("unexpected NetworkPolicy PUT request: %+v", rPut)
	}
	if !strings.Contains(rPut.Body, `"policyTypes":["Ingress"]`) ||
		!strings.Contains(rPut.Body, `"ingress":[]`) ||
		strings.Contains(rPut.Body, `"egress"`) {
		t.Fatalf("unexpected NetworkPolicy PUT JSON body: %s", rPut.Body)
	}

	// 8. HTTP error sanitization (strips ESC/BEL control chars and caps length).
	mu.Lock()
	failWithControlChars = true
	mu.Unlock()

	failTask := sign(t, "task-k8s-err-sanitize", protocol.ActionK8sRolloutRestart, protocol.ActionParameters{
		K8sRolloutRestart: &protocol.K8sRolloutRestartParams{
			Namespace: "apps",
			Kind:      protocol.K8sKindDaemonSet,
			Name:      "log-shipper",
		},
	})
	res := execRW.Execute(context.Background(), failTask)
	if res.Status != protocol.TaskStatusFailed {
		t.Fatalf("expected TaskStatusFailed on HTTP 403, got %s", res.Status)
	}
	if strings.ContainsRune(res.Detail, '\x1b') || strings.ContainsRune(res.Detail, '\x07') || len(res.Detail) > 512 {
		t.Fatalf("expected sanitized bounded error detail, got len=%d %q", len(res.Detail), res.Detail)
	}
}
