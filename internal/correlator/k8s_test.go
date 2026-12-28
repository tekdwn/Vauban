package correlator

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/tekdwn/Vauban/internal/store"
	"github.com/tekdwn/Vauban/pkg/crypto"
	"github.com/tekdwn/Vauban/pkg/protocol"
)

func TestKubernetesPurpleTeamCorrelationAndAutoResolution(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer st.Close()

	now := time.Date(2026, 12, 28, 2, 10, 0, 0, time.UTC)
	eng := New(st, func() time.Time { return now })

	// Map k8s-node-1 to public cluster endpoint k8s-edge.vauban.example.com (only 443 is intended_public).
	if err := st.UpsertHostPolicy(ctx, protocol.HostExposurePolicy{
		AgentID:             "starfort-k8s-node-1",
		ExternalTargets:     []string{"k8s-edge.vauban.example.com"},
		IntendedPublicPorts: []uint16{443},
		UpdatedAt:           now,
	}); err != nil {
		t.Fatalf("UpsertHostPolicy: %v", err)
	}

	// 1. Ingest starfort Kubernetes posture on node-1:
	// - vauban-system/vauban-starfort DaemonSet pod with HostNetwork=true (MUST BE SKIPPED!)
	// - kube-system/kube-proxy DaemonSet pod with HostNetwork=true (MUST BE SKIPPED!)
	// - payments/legacy-exporter Deployment (2 replica pods) with Privileged=true (1 grouped CRITICAL finding)
	// - apps/debug-sniffer Pod with HostNetwork=true (1 HIGH finding)
	// - payments/public-checkout Ingress without TLS (1 HIGH finding)
	// - payments/secure-api Ingress with TLS (MUST NOT trigger)
	node1Inv := protocol.HostInventory{
		AgentID:     "starfort-k8s-node-1",
		Hostname:    "k8s-worker-01.internal",
		CollectedAt: now,
		OS:          protocol.OSMetadata{Family: "linux", Architecture: "amd64"},
		Kubernetes: &protocol.KubernetesPosture{
			ClusterName: "prod-k8s",
			NodeName:    "k8s-worker-01",
			K8sVersion:  "v1.31.2",
			Pods: []protocol.K8sPodSummary{
				{
					Namespace:    "vauban-system",
					Name:         "vauban-starfort-x7q2m",
					NodeName:     "k8s-worker-01",
					WorkloadKind: "DaemonSet",
					WorkloadName: "vauban-starfort",
					HostNetwork:  true,
				},
				{
					Namespace:    "kube-system",
					Name:         "kube-proxy-9k2lp",
					NodeName:     "k8s-worker-01",
					WorkloadKind: "DaemonSet",
					WorkloadName: "kube-proxy",
					HostNetwork:  true,
				},
				{
					Namespace:    "payments",
					Name:         "legacy-exporter-6c9d-aaa",
					NodeName:     "k8s-worker-01",
					WorkloadKind: "Deployment",
					WorkloadName: "legacy-exporter",
					Image:        "registry.internal/exporter:1.0",
					Privileged:   true,
				},
				{
					Namespace:    "payments",
					Name:         "legacy-exporter-6c9d-bbb",
					NodeName:     "k8s-worker-01",
					WorkloadKind: "Deployment",
					WorkloadName: "legacy-exporter",
					Image:        "registry.internal/exporter:1.0",
					Privileged:   true,
				},
				{
					Namespace:   "apps",
					Name:        "debug-sniffer-pod",
					NodeName:    "k8s-worker-01",
					Image:       "nicolaka/netshoot:latest",
					HostNetwork: true,
				},
			},
			Ingresses: []protocol.K8sIngressExposure{
				{
					Namespace: "payments",
					Name:      "public-checkout",
					Hosts:     []string{"checkout.vauban.example.com"},
					HasTLS:    false,
				},
				{
					Namespace: "payments",
					Name:      "secure-api",
					Hosts:     []string{"api.vauban.example.com"},
					TLSHosts:  []string{"api.vauban.example.com"},
					HasTLS:    true,
				},
			},
		},
	}
	if err := st.SaveHostInventory(ctx, node1Inv); err != nil {
		t.Fatalf("SaveHostInventory(node1): %v", err)
	}

	// Also ingest a second cluster node with its own privileged pod to verify per-agent auto-resolution isolation.
	node2Inv := protocol.HostInventory{
		AgentID:     "starfort-k8s-node-2",
		Hostname:    "k8s-worker-02.internal",
		CollectedAt: now,
		OS:          protocol.OSMetadata{Family: "linux", Architecture: "amd64"},
		Kubernetes: &protocol.KubernetesPosture{
			ClusterName: "prod-k8s",
			NodeName:    "k8s-worker-02",
			Pods: []protocol.K8sPodSummary{
				{
					Namespace:  "batch",
					Name:       "gpu-runner-01",
					Privileged: true,
				},
			},
		},
	}
	if err := st.SaveHostInventory(ctx, node2Inv); err != nil {
		t.Fatalf("SaveHostInventory(node2): %v", err)
	}

	// Correlate before any sapper perimeter report exists -> K8s inventory rules must fire immediately!
	deltaInv, err := eng.CorrelateAllWithDelta(ctx)
	if err != nil {
		t.Fatalf("CorrelateAllWithDelta(inventories): %v", err)
	}
	if len(deltaInv.NewlyOpened) != 4 || len(deltaInv.OpenFindings) != 4 {
		t.Fatalf("expected 4 K8s inventory findings (3 on node-1, 1 on node-2), got newlyOpened=%d open=%+v",
			len(deltaInv.NewlyOpened), deltaInv.OpenFindings)
	}

	// 2. External sapper report finds TCP 6443 (K8s API) and TCP 10250 (Kubelet) externally reachable!
	repExposed := protocol.PerimeterAuditReport{
		JobID:             "job-k8s-perim-01",
		AgentID:           "sapper-01",
		TargetHost:        "k8s-edge.vauban.example.com",
		OwnershipVerified: true,
		AuditedAt:         now.Add(10 * time.Second),
		PortResults: []protocol.PortReachability{
			{Port: 443, Reachable: true, LatencyMs: 5},
			{Port: 6443, Reachable: true, LatencyMs: 7},
			{Port: 10250, Reachable: true, LatencyMs: 8},
		},
	}
	submitAuthorizedReport(t, ctx, st, "sapper-01", repExposed, now.Add(10*time.Second))

	deltaPerim, err := eng.CorrelateReport(ctx, repExposed)
	if err != nil {
		t.Fatalf("CorrelateReport(repExposed): %v", err)
	}
	if len(deltaPerim.NewlyOpened) != 2 {
		t.Fatalf("expected 2 newly opened external K8s findings (6443 + 10250), got %d: %+v",
			len(deltaPerim.NewlyOpened), deltaPerim.NewlyOpened)
	}

	byRule := make(map[string][]protocol.SecurityFinding)
	for _, f := range deltaPerim.OpenFindings {
		byRule[f.Rule] = append(byRule[f.Rule], f)
	}

	if got := byRule["k8s_api_exposed"]; len(got) != 1 || got[0].Severity != protocol.SeverityCritical || got[0].Port != 6443 {
		t.Fatalf("unexpected k8s_api_exposed findings: %+v", got)
	}
	if got := byRule["k8s_kubelet_exposed"]; len(got) != 1 || got[0].Severity != protocol.SeverityCritical || got[0].Port != 10250 {
		t.Fatalf("unexpected k8s_kubelet_exposed findings: %+v", got)
	}
	if got := byRule["k8s_privileged_workload"]; len(got) != 2 {
		t.Fatalf("expected 2 k8s_privileged_workload findings across node-1 and node-2, got %+v", got)
	}
	for _, f := range byRule["k8s_privileged_workload"] {
		if f.Severity != protocol.SeverityCritical {
			t.Fatalf("expected CRITICAL severity on k8s_privileged_workload, got %+v", f)
		}
	}
	if got := byRule["k8s_host_network_workload"]; len(got) != 1 || got[0].Severity != protocol.SeverityHigh || got[0].AgentID != "starfort-k8s-node-1" {
		t.Fatalf("expected exactly 1 HIGH k8s_host_network_workload (skipping kube-system & vauban-system), got %+v", got)
	}
	if got := byRule["k8s_ingress_no_tls"]; len(got) != 1 || got[0].Severity != protocol.SeverityHigh {
		t.Fatalf("expected 1 HIGH k8s_ingress_no_tls finding, got %+v", got)
	}

	// 3. Test OnRemediationCompleted for all 3 K8s remediation ActionTypes.
	_, adminPriv, _ := crypto.GenerateEd25519KeyPair()
	k8sActions := []struct {
		id     string
		agent  string
		action protocol.ActionType
		params protocol.ActionParameters
	}{
		{
			id:     "task-k8s-restart",
			agent:  "starfort-k8s-node-1",
			action: protocol.ActionK8sRolloutRestart,
			params: protocol.ActionParameters{
				K8sRolloutRestart: &protocol.K8sRolloutRestartParams{
					Namespace: "payments",
					Kind:      protocol.K8sKindDeployment,
					Name:      "legacy-exporter",
				},
			},
		},
		{
			id:     "task-k8s-scale",
			agent:  "starfort-k8s-node-1",
			action: protocol.ActionK8sScaleWorkload,
			params: protocol.ActionParameters{
				K8sScaleWorkload: &protocol.K8sScaleWorkloadParams{
					Namespace: "payments",
					Kind:      protocol.K8sKindDeployment,
					Name:      "legacy-exporter",
					Replicas:  0,
				},
			},
		},
		{
			id:     "task-k8s-netpol",
			agent:  "starfort-k8s-node-1",
			action: protocol.ActionK8sApplyNetworkPolicy,
			params: protocol.ActionParameters{
				K8sApplyNetworkPolicy: &protocol.K8sApplyNetworkPolicyParams{
					Namespace:        "payments",
					PolicyName:       "isolate-exporter",
					PodSelectorKey:   "app",
					PodSelectorValue: "legacy-exporter",
					DenyIngress:      true,
				},
			},
		},
	}

	for _, tc := range k8sActions {
		task := protocol.SignedRemediationTask{
			TaskID:        tc.id,
			TargetAgentID: tc.agent,
			Action:        tc.action,
			Parameters:    tc.params,
			IssuedAt:      now,
			ExpiresAt:     now.Add(10 * time.Minute),
		}
		if err := crypto.SignRemediationTask(adminPriv, &task); err != nil {
			t.Fatalf("SignRemediationTask(%s): %v", tc.id, err)
		}
		vJobs, err := eng.OnRemediationCompleted(ctx, task, protocol.RemediationTaskResult{
			TaskID:      tc.id,
			AgentID:     tc.agent,
			Status:      protocol.TaskStatusSucceeded,
			CompletedAt: now.Add(20 * time.Second),
		})
		if err != nil || len(vJobs) != 1 {
			t.Fatalf("OnRemediationCompleted(%s): expected 1 verification job, got %+v (err=%v)", tc.action, vJobs, err)
		}
		if !slices.Contains(vJobs[0].Ports, 6443) || !slices.Contains(vJobs[0].Ports, 10250) {
			t.Fatalf("expected verification job for %s to re-probe open K8s ports 6443 & 10250, got %v", tc.action, vJobs[0].Ports)
		}
	}

	// Internal-only K8s node (node-2 has no HostExposurePolicy) completes K8s remediation cleanly with 0 sapper jobs.
	internalK8sTask := protocol.SignedRemediationTask{
		TaskID:        "task-k8s-node2-scale",
		TargetAgentID: "starfort-k8s-node-2",
		Action:        protocol.ActionK8sScaleWorkload,
		Parameters: protocol.ActionParameters{
			K8sScaleWorkload: &protocol.K8sScaleWorkloadParams{
				Namespace: "batch",
				Kind:      protocol.K8sKindDeployment,
				Name:      "gpu-runner",
				Replicas:  0,
			},
		},
		IssuedAt:  now,
		ExpiresAt: now.Add(10 * time.Minute),
	}
	_ = crypto.SignRemediationTask(adminPriv, &internalK8sTask)
	noJobs, err := eng.OnRemediationCompleted(ctx, internalK8sTask, protocol.RemediationTaskResult{
		TaskID:      internalK8sTask.TaskID,
		AgentID:     "starfort-k8s-node-2",
		Status:      protocol.TaskStatusSucceeded,
		CompletedAt: now.Add(25 * time.Second),
	})
	if err != nil || len(noJobs) != 0 {
		t.Fatalf("expected 0 sapper jobs for internal-only K8s node-2, got %+v (err=%v)", noJobs, err)
	}

	// 4. Auto-resolution: node-1 fixes privileged workload, removes hostNetwork debug pod, enables TLS on ingress;
	// sapper confirms 6443 & 10250 are firewalled closed; node-2's privileged pod MUST remain open!
	later := now.Add(2 * time.Minute)
	eng = New(st, func() time.Time { return later })

	node1Fixed := node1Inv
	node1Fixed.CollectedAt = later
	node1Fixed.Kubernetes = &protocol.KubernetesPosture{
		ClusterName: "prod-k8s",
		NodeName:    "k8s-worker-01",
		Pods: []protocol.K8sPodSummary{
			{
				Namespace:    "vauban-system",
				Name:         "vauban-starfort-x7q2m",
				WorkloadKind: "DaemonSet",
				WorkloadName: "vauban-starfort",
				HostNetwork:  true,
			},
			{
				Namespace:    "payments",
				Name:         "legacy-exporter-7f8e-ccc",
				WorkloadKind: "Deployment",
				WorkloadName: "legacy-exporter",
				Privileged:   false,
			},
		},
		Ingresses: []protocol.K8sIngressExposure{
			{
				Namespace: "payments",
				Name:      "public-checkout",
				Hosts:     []string{"checkout.vauban.example.com"},
				TLSHosts:  []string{"checkout.vauban.example.com"},
				HasTLS:    true,
			},
		},
	}
	if err := st.SaveHostInventory(ctx, node1Fixed); err != nil {
		t.Fatalf("SaveHostInventory(node1Fixed): %v", err)
	}

	deltaAfterInvFix, err := eng.CorrelateAllWithDelta(ctx)
	if err != nil {
		t.Fatalf("CorrelateAllWithDelta(after node1 fix): %v", err)
	}
	if len(deltaAfterInvFix.NewlyResolved) != 3 {
		t.Fatalf("expected 3 node-1 K8s inventory findings auto-resolved, got %d: %+v",
			len(deltaAfterInvFix.NewlyResolved), deltaAfterInvFix.NewlyResolved)
	}

	repClosed := protocol.PerimeterAuditReport{
		JobID:             "job-k8s-perim-02-closed",
		AgentID:           "sapper-01",
		TargetHost:        "k8s-edge.vauban.example.com",
		OwnershipVerified: true,
		AuditedAt:         later.Add(10 * time.Second),
		PortResults: []protocol.PortReachability{
			{Port: 443, Reachable: true, LatencyMs: 5},
			{Port: 6443, Reachable: false, Error: "i/o timeout"},
			{Port: 10250, Reachable: false, Error: "i/o timeout"},
		},
	}
	// Drain queued verification jobs first so sapper-01 can claim and submit repClosed cleanly.
	for i := 0; i < 4; i++ {
		claimed, _ := st.ClaimPerimeterJobs(ctx, "sapper-drain", 1, later)
		for _, cj := range claimed {
			_ = st.SavePerimeterReport(ctx, protocol.PerimeterAuditReport{
				JobID:      cj.JobID,
				AgentID:    "sapper-drain",
				TargetHost: cj.TargetHost,
				AuditedAt:  later,
				PortResults: []protocol.PortReachability{
					{Port: 443, Reachable: true, LatencyMs: 4},
				},
			}, later)
		}
	}
	submitAuthorizedReport(t, ctx, st, "sapper-01", repClosed, later.Add(10*time.Second))

	deltaFinal, err := eng.CorrelateReport(ctx, repClosed)
	if err != nil {
		t.Fatalf("CorrelateReport(repClosed): %v", err)
	}
	if len(deltaFinal.NewlyResolved) != 2 {
		t.Fatalf("expected 2 external K8s port findings resolved, got %d: %+v",
			len(deltaFinal.NewlyResolved), deltaFinal.NewlyResolved)
	}
	// Only node-2's privileged pod should remain open!
	if len(deltaFinal.OpenFindings) != 1 ||
		deltaFinal.OpenFindings[0].AgentID != "starfort-k8s-node-2" ||
		deltaFinal.OpenFindings[0].Rule != "k8s_privileged_workload" {
		t.Fatalf("expected only node-2 privileged workload finding to remain open, got %+v", deltaFinal.OpenFindings)
	}
}
