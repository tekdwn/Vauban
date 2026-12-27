package server

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/tekdwn/Vauban/internal/store"
	"github.com/tekdwn/Vauban/pkg/protocol"
)

const defaultSchedulerInterval = 15 * time.Second

type scheduleWriteRequest struct {
	ScheduleID       string     `json:"schedule_id,omitempty"`
	TargetHost       string     `json:"target_host"`
	Ports            []uint16   `json:"ports"`
	IntervalSeconds  int        `json:"interval_seconds"`
	CheckTLS         bool       `json:"check_tls"`
	CheckHTTPHeaders bool       `json:"check_http_headers"`
	CheckHTTPPaths   bool       `json:"check_http_paths,omitempty"`
	CheckSSH         bool       `json:"check_ssh,omitempty"`
	Enabled          *bool      `json:"enabled,omitempty"`
	LastRunAt        *time.Time `json:"last_run_at,omitempty"`
	NextRunAt        *time.Time `json:"next_run_at,omitempty"`
	CreatedAt        time.Time  `json:"created_at,omitempty"`
}

func (cp *ControlPlane) startScheduler(ctx context.Context) {
	cp.schedulerOnce.Do(func() {
		interval := cp.schedulerInterval
		if interval <= 0 {
			interval = defaultSchedulerInterval
		}
		cp.spawnBackground(func(bgCtx context.Context) {
			ticker := time.NewTicker(interval)
			defer ticker.Stop()

			for {
				select {
				case <-ctx.Done():
					return
				case <-bgCtx.Done():
					return
				case <-cp.shutdownCh:
					return
				case <-ticker.C:
					_, _ = cp.RunSchedulerTick(bgCtx)
				}
			}
		})
	})
}

// RunSchedulerTick evaluates due enabled AuditSchedules once, enqueuing a PerimeterAuditJob
// for each due schedule, advancing LastRunAt and NextRunAt, and broadcasting schedule_triggered.
func (cp *ControlPlane) RunSchedulerTick(ctx context.Context) (int, error) {
	now := cp.nowFn().UTC()
	due, err := cp.store.ListDueAuditSchedules(ctx, now)
	if err != nil {
		return 0, err
	}

	triggered := 0
	for _, sched := range due {
		jobID, err := generatePrefixedID("job-sched-")
		if err != nil {
			return triggered, err
		}
		job := protocol.PerimeterAuditJob{
			JobID:            jobID,
			TargetHost:       sched.TargetHost,
			Ports:            slices.Clone(sched.Ports),
			CheckTLS:         sched.CheckTLS,
			CheckHTTPHeaders: sched.CheckHTTPHeaders,
			CheckHTTPPaths:   sched.CheckHTTPPaths,
			CheckSSH:         sched.CheckSSH,
			CreatedAt:        now,
		}
		if err := cp.store.EnqueuePerimeterJob(ctx, job, ""); err != nil {
			continue
		}

		lastRun := now
		nextRun := now.Add(time.Duration(sched.IntervalSeconds) * time.Second)
		sched.LastRunAt = &lastRun
		sched.NextRunAt = &nextRun
		if err := cp.store.UpsertAuditSchedule(ctx, sched); err != nil {
			return triggered, err
		}

		triggered++
		cp.publishEvent(protocol.ControlPlaneEvent{
			Type:       EventScheduleTriggered,
			Timestamp:  now,
			TargetHost: sched.TargetHost,
			JobID:      job.JobID,
			Detail:     sched.ScheduleID,
		})
	}
	return triggered, nil
}

func (cp *ControlPlane) handleAdminListSchedules(w http.ResponseWriter, r *http.Request) {
	schedules, err := cp.store.ListAuditSchedules(r.Context())
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to list audit schedules")
		return
	}
	if schedules == nil {
		schedules = []protocol.AuditSchedule{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"schedules": schedules})
}

func (cp *ControlPlane) handleAdminCreateSchedule(w http.ResponseWriter, r *http.Request) {
	var req scheduleWriteRequest
	if code, err := decodeJSON(w, r, &req); err != nil {
		writeJSONError(w, code, err.Error())
		return
	}

	now := cp.nowFn().UTC()
	schedID := strings.TrimSpace(req.ScheduleID)
	if schedID == "" {
		var err error
		schedID, err = generatePrefixedID("sched-")
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, "failed to generate schedule_id")
			return
		}
	}

	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	createdAt := req.CreatedAt
	if createdAt.IsZero() {
		createdAt = now
	}
	nextRunAt := req.NextRunAt
	if (nextRunAt == nil || nextRunAt.IsZero()) && req.IntervalSeconds > 0 {
		t := now.Add(time.Duration(req.IntervalSeconds) * time.Second)
		nextRunAt = &t
	}

	sched := protocol.AuditSchedule{
		ScheduleID:       schedID,
		TargetHost:       strings.TrimSpace(req.TargetHost),
		Ports:            req.Ports,
		IntervalSeconds:  req.IntervalSeconds,
		CheckTLS:         req.CheckTLS,
		CheckHTTPHeaders: req.CheckHTTPHeaders,
		CheckHTTPPaths:   req.CheckHTTPPaths,
		CheckSSH:         req.CheckSSH,
		Enabled:          enabled,
		LastRunAt:        req.LastRunAt,
		NextRunAt:        nextRunAt,
		CreatedAt:        createdAt,
	}
	if err := sched.Validate(); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	if existing, err := cp.store.GetAuditSchedule(r.Context(), sched.ScheduleID); err == nil && existing != nil {
		writeJSONError(w, http.StatusConflict, "schedule_id already exists")
		return
	} else if err != nil && !errors.Is(err, store.ErrNotFound) {
		writeJSONError(w, http.StatusInternalServerError, "failed to check schedule")
		return
	}

	if err := cp.store.UpsertAuditSchedule(r.Context(), sched); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to create audit schedule")
		return
	}
	writeJSON(w, http.StatusCreated, sched)
}

func (cp *ControlPlane) handleAdminUpdateSchedule(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if !protocol.IsValidIdentifier(id) {
		writeJSONError(w, http.StatusBadRequest, "invalid schedule_id")
		return
	}

	existing, err := cp.store.GetAuditSchedule(r.Context(), id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeJSONError(w, http.StatusNotFound, "audit schedule not found")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, "failed to load audit schedule")
		return
	}

	var req scheduleWriteRequest
	if code, err := decodeJSON(w, r, &req); err != nil {
		writeJSONError(w, code, err.Error())
		return
	}
	if req.ScheduleID != "" && req.ScheduleID != id {
		writeJSONError(w, http.StatusBadRequest, "schedule_id in payload does not match URL path")
		return
	}

	now := cp.nowFn().UTC()
	enabled := existing.Enabled
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	createdAt := existing.CreatedAt
	if !req.CreatedAt.IsZero() {
		createdAt = req.CreatedAt
	}
	lastRunAt := existing.LastRunAt
	if req.LastRunAt != nil {
		lastRunAt = req.LastRunAt
	}
	nextRunAt := req.NextRunAt
	targetHost := strings.TrimSpace(req.TargetHost)
	ports := req.Ports
	intervalSeconds := req.IntervalSeconds
	isPartialToggle := targetHost == "" && len(ports) == 0 && intervalSeconds == 0
	if targetHost == "" {
		targetHost = existing.TargetHost
	}
	if len(ports) == 0 {
		ports = existing.Ports
	}
	if intervalSeconds == 0 {
		intervalSeconds = existing.IntervalSeconds
	}
	checkTLS := req.CheckTLS
	checkHTTPHeaders := req.CheckHTTPHeaders
	checkHTTPPaths := req.CheckHTTPPaths
	checkSSH := req.CheckSSH
	if isPartialToggle {
		checkTLS = existing.CheckTLS
		checkHTTPHeaders = existing.CheckHTTPHeaders
		checkHTTPPaths = existing.CheckHTTPPaths
		checkSSH = existing.CheckSSH
	}
	if (nextRunAt == nil || nextRunAt.IsZero()) && intervalSeconds > 0 {
		t := now.Add(time.Duration(intervalSeconds) * time.Second)
		nextRunAt = &t
	}

	sched := protocol.AuditSchedule{
		ScheduleID:       id,
		TargetHost:       targetHost,
		Ports:            ports,
		IntervalSeconds:  intervalSeconds,
		CheckTLS:         checkTLS,
		CheckHTTPHeaders: checkHTTPHeaders,
		CheckHTTPPaths:   checkHTTPPaths,
		CheckSSH:         checkSSH,
		Enabled:          enabled,
		LastRunAt:        lastRunAt,
		NextRunAt:        nextRunAt,
		CreatedAt:        createdAt,
	}
	if err := sched.Validate(); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	if err := cp.store.UpsertAuditSchedule(r.Context(), sched); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to update audit schedule")
		return
	}
	writeJSON(w, http.StatusOK, sched)
}

func (cp *ControlPlane) handleAdminDeleteSchedule(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if !protocol.IsValidIdentifier(id) {
		writeJSONError(w, http.StatusBadRequest, "invalid schedule_id")
		return
	}
	if err := cp.store.DeleteAuditSchedule(r.Context(), id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeJSONError(w, http.StatusNotFound, "audit schedule not found")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, "failed to delete audit schedule")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"deleted":     true,
		"schedule_id": id,
	})
}
