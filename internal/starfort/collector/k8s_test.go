package collector

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func TestCollectorKubernetesPostureTLSAndSoftFail(t *testing.T) {
	const expectedBearer = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.k8s-sa-test-token"
	var denyIngresses atomic.Bool
	var lastPodsQuery atomic.Value

	mux := http.NewServeMux()
	mux.HandleFunc("/version", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+expectedBearer {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{
			"gitVersion": "v1.31.2",
		})
	})
	mux.HandleFunc("/api/v1/pods", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+expectedBearer {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		lastPodsQuery.Store(r.URL.Query().Get("fieldSelector"))
		_, _ = w.Write([]byte(`{
			"items": [
				{
					"metadata": {
						"name": "kube-proxy-x9k2",
						"namespace": "kube-system",
						"ownerReferences": [
							{"kind": "DaemonSet", "name": "kube-proxy", "controller": true}
						]
					},
					"spec": {
						"nodeName": "worker-01",
						"serviceAccountName": "kube-proxy",
						"hostNetwork": true,
						"hostPID": true,
						"containers": [
							{
								"name": "kube-proxy",
								"image": "registry.k8s.io/kube-proxy:v1.31.2",
								"securityContext": {
									"privileged": true,
									"runAsUser": 0
								}
							}
						]
					},
					"status": {"phase": "Running"}
				},
				{
					"metadata": {
						"name": "payments-api-7f8d9c6b4-m4p2q",
						"namespace": "apps",
						"labels": {"pod-template-hash": "7f8d9c6b4"},
						"ownerReferences": [
							{"kind": "ReplicaSet", "name": "payments-api-7f8d9c6b4", "controller": true}
						]
					},
					"spec": {
						"nodeName": "worker-01",
						"serviceAccountName": "payments-sa",
						"securityContext": {
							"runAsNonRoot": false
						},
						"containers": [
							{
								"name": "api",
								"image": "ghcr.io/vauban/payments:2.1.0"
							}
						]
					},
					"status": {"phase": "Running"}
				},
				{
					"metadata": {
						"name": "frontend-6d4cf56db6-abcde",
						"namespace": "apps",
						"ownerReferences": [
							{"kind": "ReplicaSet", "name": "frontend-6d4cf56db6", "controller": true}
						]
					},
					"spec": {
						"nodeName": "worker-01",
						"serviceAccountName": "frontend-sa",
						"securityContext": {
							"runAsNonRoot": true,
							"runAsUser": 10001
						},
						"containers": [
							{
								"name": "web",
								"image": "ghcr.io/vauban/frontend:1.4.0",
								"securityContext": {
									"privileged": false,
									"readOnlyRootFilesystem": true
								}
							}
						]
					},
					"status": {"phase": "Running"}
				}
			]
		}`))
	})
	mux.HandleFunc("/api/v1/services", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+expectedBearer {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte(`{
			"items": [
				{
					"metadata": {"name": "internal-redis", "namespace": "apps"},
					"spec": {
						"type": "ClusterIP",
						"ports": [{"port": 6379}]
					}
				},
				{
					"metadata": {"name": "payments-nodeport", "namespace": "apps"},
					"spec": {
						"type": "NodePort",
						"ports": [{"port": 8080, "nodePort": 30080}]
					}
				},
				{
					"metadata": {"name": "public-gateway", "namespace": "ingress-nginx"},
					"spec": {
						"type": "LoadBalancer",
						"ports": [{"port": 443, "nodePort": 30443}]
					},
					"status": {
						"loadBalancer": {
							"ingress": [{"ip": "203.0.113.50"}]
						}
					}
				}
			]
		}`))
	})
	mux.HandleFunc("/apis/networking.k8s.io/v1/ingresses", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+expectedBearer {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if denyIngresses.Load() {
			http.Error(w, `{"kind":"Status","reason":"Forbidden","code":403}`, http.StatusForbidden)
			return
		}
		_, _ = w.Write([]byte(`{
			"items": [
				{
					"metadata": {"name": "frontend-tls", "namespace": "apps"},
					"spec": {
						"rules": [{"host": "app.vauban.example.com"}],
						"tls": [{"hosts": ["app.vauban.example.com"], "secretName": "app-tls"}]
					}
				},
				{
					"metadata": {"name": "legacy-http", "namespace": "apps"},
					"spec": {
						"rules": [{"host": "legacy.vauban.example.com"}]
					}
				}
			]
		}`))
	})

	ts := httptest.NewTLSServer(mux)
	defer ts.Close()

	tmp := t.TempDir()
	procRoot := filepath.Join(tmp, "proc")
	sysRoot := filepath.Join(tmp, "sys")
	if err := os.MkdirAll(filepath.Join(procRoot, "net"), 0o755); err != nil {
		t.Fatalf("mkdir proc/net: %v", err)
	}
	if err := os.MkdirAll(sysRoot, 0o755); err != nil {
		t.Fatalf("mkdir sys: %v", err)
	}

	caPath := filepath.Join(tmp, "k8s-ca.crt")
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ts.Certificate().Raw})
	if err := os.WriteFile(caPath, caPEM, 0o644); err != nil {
		t.Fatalf("write k8s ca.crt: %v", err)
	}
	tokenPath := filepath.Join(tmp, "token")
	if err := os.WriteFile(tokenPath, []byte(expectedBearer+"\n"), 0o600); err != nil {
		t.Fatalf("write token: %v", err)
	}

	var logBuf bytes.Buffer
	le := true
	fixedNow := time.Date(2026, 12, 28, 2, 10, 0, 0, time.UTC)
	coll := New(Options{
		ProcRoot:             procRoot,
		SysRoot:              sysRoot,
		OSReleasePath:        filepath.Join(tmp, "missing-os"),
		SSHDConfigPath:       filepath.Join(tmp, "missing-sshd"),
		UFWConfigPath:        filepath.Join(tmp, "missing-ufw"),
		UpdatesAvailablePath: filepath.Join(tmp, "missing-updates"),
		HostnameFn:           func() (string, error) { return "worker-01.k8s.local", nil },
		Runner:               &fakeCollectorRunner{},
		NowFn:                func() time.Time { return fixedNow },
		LittleEndian:         &le,
		Kube: &KubeOptions{
			Enabled:     true,
			ClusterName: "prod-eu",
			APIServer:   ts.URL,
			TokenPath:   tokenPath,
			CAPath:      caPath,
			NodeName:    "worker-01",
			LogOut:      &logBuf,
		},
	})

	inv, err := coll.Collect(context.Background(), "starfort-k8s-01")
	if err != nil {
		t.Fatalf("Collect() failed: %v", err)
	}
	if inv.Kubernetes == nil {
		t.Fatalf("expected populated inv.Kubernetes posture")
	}
	if got := lastPodsQuery.Load(); got != "spec.nodeName=worker-01" {
		t.Fatalf("pods fieldSelector = %v, want spec.nodeName=worker-01", got)
	}
	if inv.Kubernetes.ClusterName != "prod-eu" || inv.Kubernetes.NodeName != "worker-01" || inv.Kubernetes.K8sVersion != "v1.31.2" {
		t.Fatalf("unexpected Kubernetes header fields: %+v", inv.Kubernetes)
	}

	if len(inv.Kubernetes.Pods) != 3 {
		t.Fatalf("expected 3 pods, got %+v", inv.Kubernetes.Pods)
	}
	p0 := inv.Kubernetes.Pods[0]
	if !p0.Privileged || !p0.HostNetwork || !p0.HostPID || !p0.RunAsRoot || p0.ReadOnlyRootFS ||
		p0.WorkloadKind != "DaemonSet" || p0.WorkloadName != "kube-proxy" {
		t.Fatalf("unexpected privileged daemonset pod[0]: %+v", p0)
	}
	p1 := inv.Kubernetes.Pods[1]
	if p1.Privileged || !p1.RunAsRoot || p1.WorkloadKind != "Deployment" || p1.WorkloadName != "payments-api" || p1.ServiceAccount != "payments-sa" {
		t.Fatalf("unexpected runAsNonRoot=false deployment pod[1]: %+v", p1)
	}
	p2 := inv.Kubernetes.Pods[2]
	if p2.Privileged || p2.RunAsRoot || !p2.ReadOnlyRootFS || p2.WorkloadKind != "Deployment" || p2.WorkloadName != "frontend" {
		t.Fatalf("unexpected hardened deployment pod[2]: %+v", p2)
	}

	if len(inv.Kubernetes.Services) != 2 {
		t.Fatalf("expected 2 exposed services (ClusterIP excluded), got %+v", inv.Kubernetes.Services)
	}
	if inv.Kubernetes.Services[0].Name != "payments-nodeport" || inv.Kubernetes.Services[0].Type != "NodePort" ||
		len(inv.Kubernetes.Services[0].NodePorts) != 1 || inv.Kubernetes.Services[0].NodePorts[0] != 30080 {
		t.Fatalf("unexpected NodePort service[0]: %+v", inv.Kubernetes.Services[0])
	}
	if inv.Kubernetes.Services[1].Name != "public-gateway" || inv.Kubernetes.Services[1].Type != "LoadBalancer" ||
		len(inv.Kubernetes.Services[1].ExternalIPs) != 1 || inv.Kubernetes.Services[1].ExternalIPs[0] != "203.0.113.50" {
		t.Fatalf("unexpected LoadBalancer service[1]: %+v", inv.Kubernetes.Services[1])
	}

	if len(inv.Kubernetes.Ingresses) != 2 {
		t.Fatalf("expected 2 ingresses, got %+v", inv.Kubernetes.Ingresses)
	}
	if !inv.Kubernetes.Ingresses[0].HasTLS || len(inv.Kubernetes.Ingresses[0].TLSHosts) != 1 || inv.Kubernetes.Ingresses[0].TLSHosts[0] != "app.vauban.example.com" {
		t.Fatalf("expected TLS ingress[0], got %+v", inv.Kubernetes.Ingresses[0])
	}
	if inv.Kubernetes.Ingresses[1].HasTLS || len(inv.Kubernetes.Ingresses[1].Hosts) != 1 || inv.Kubernetes.Ingresses[1].Hosts[0] != "legacy.vauban.example.com" {
		t.Fatalf("expected non-TLS ingress[1], got %+v", inv.Kubernetes.Ingresses[1])
	}

	// Verify RBAC 403 soft-fail on one resource does not crash inventory collection.
	denyIngresses.Store(true)
	invSoft, err := coll.Collect(context.Background(), "starfort-k8s-01")
	if err != nil {
		t.Fatalf("Collect() should soft-fail on 403 ingresses, got error: %v", err)
	}
	if invSoft.Kubernetes == nil || len(invSoft.Kubernetes.Pods) != 3 || len(invSoft.Kubernetes.Services) != 2 || len(invSoft.Kubernetes.Ingresses) != 0 {
		t.Fatalf("unexpected posture on 403 ingresses soft-fail: %+v", invSoft.Kubernetes)
	}
}
