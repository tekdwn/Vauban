package store

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/tekdwn/Vauban/pkg/crypto"
	"github.com/tekdwn/Vauban/pkg/protocol"
)

func TestSQLiteStoreLifecycle(t *testing.T) {
	ctx := context.Background()
	st, err := Open(":memory:")
	if err != nil {
		t.Fatalf("Open(:memory:) failed: %v", err)
	}
	defer st.Close()

	now := time.Date(2026, 12, 22, 14, 0, 0, 0, time.UTC)

	// 1. Agent registration & role conflict prevention.
	if err := st.UpsertAgent(ctx, "starfort-01", string(crypto.RoleStarfort), "db01.internal", "0.1.0", now); err != nil {
		t.Fatalf("UpsertAgent starfort: %v", err)
	}
	if err := st.UpsertAgent(ctx, "starfort-01", string(crypto.RoleSapper), "spoof.ext", "0.1.0", now.Add(time.Minute)); !errors.Is(err, ErrAgentRoleConflict) {
		t.Fatalf("expected ErrAgentRoleConflict on role switch, got %v", err)
	}
	agents, err := st.ListAgents(ctx)
	if err != nil || len(agents) != 1 || agents[0].Hostname != "db01.internal" {
		t.Fatalf("ListAgents unexpected result: %+v, err=%v", agents, err)
	}

	// 2. HostInventory persistence.
	inv := protocol.HostInventory{
		AgentID:     "starfort-01",
		Hostname:    "db01.internal",
		CollectedAt: now,
		OS:          protocol.OSMetadata{Family: "linux", Architecture: "amd64"},
		ListeningSockets: []protocol.ListeningSocket{
			{Protocol: protocol.ProtocolTCP, LocalAddress: "0.0.0.0", Port: 5432, ProcessName: "postgres"},
		},
	}
	if err := st.SaveHostInventory(ctx, inv); err != nil {
		t.Fatalf("SaveHostInventory: %v", err)
	}
	gotInv, err := st.GetHostInventory(ctx, "starfort-01")
	if err != nil || len(gotInv.ListeningSockets) != 1 || gotInv.ListeningSockets[0].Port != 5432 {
		t.Fatalf("GetHostInventory mismatch: %+v, err=%v", gotInv, err)
	}

	// 3. RemediationTask queue, claim, and ownership check.
	_, adminPriv, err := crypto.GenerateEd25519KeyPair()
	if err != nil {
		t.Fatalf("GenerateEd25519KeyPair: %v", err)
	}
	task := protocol.SignedRemediationTask{
		TaskID:        "task-store-001",
		TargetAgentID: "starfort-01",
		Action:        protocol.ActionReloadService,
		Parameters: protocol.ActionParameters{
			ReloadService: &protocol.ReloadServiceParams{UnitName: "postgresql.service"},
		},
		IssuedAt:  now,
		ExpiresAt: now.Add(15 * time.Minute),
	}
	if err := crypto.SignRemediationTask(adminPriv, &task); err != nil {
		t.Fatalf("SignRemediationTask: %v", err)
	}
	if err := st.EnqueueRemediationTask(ctx, task); err != nil {
		t.Fatalf("EnqueueRemediationTask: %v", err)
	}
	if err := st.EnqueueRemediationTask(ctx, task); !errors.Is(err, ErrDuplicateID) {
		t.Fatalf("expected ErrDuplicateID on duplicate task_id, got %v", err)
	}

	claimed, err := st.ClaimRemediationTasks(ctx, "starfort-01", 10, now)
	if err != nil || len(claimed) != 1 || claimed[0].TaskID != "task-store-001" {
		t.Fatalf("ClaimRemediationTasks unexpected: %+v, err=%v", claimed, err)
	}
	claimedAgain, err := st.ClaimRemediationTasks(ctx, "starfort-01", 10, now)
	if err != nil || len(claimedAgain) != 0 {
		t.Fatalf("expected 0 tasks on second claim, got %d (err=%v)", len(claimedAgain), err)
	}

	// Wrong agent attempting to complete starfort-01's task must fail with ErrTaskOwnership.
	_, err = st.CompleteRemediationTask(ctx, protocol.RemediationTaskResult{
		TaskID:      "task-store-001",
		AgentID:     "starfort-02",
		Status:      protocol.TaskStatusSucceeded,
		CompletedAt: now.Add(time.Minute),
	})
	if !errors.Is(err, ErrTaskOwnership) {
		t.Fatalf("expected ErrTaskOwnership, got %v", err)
	}

	if _, err := st.CompleteRemediationTask(ctx, protocol.RemediationTaskResult{
		TaskID:      "task-store-001",
		AgentID:     "starfort-01",
		Status:      protocol.TaskStatusSucceeded,
		Detail:      "reloaded postgresql.service",
		CompletedAt: now.Add(time.Minute),
	}); err != nil {
		t.Fatalf("CompleteRemediationTask: %v", err)
	}
}
