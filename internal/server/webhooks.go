package server

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/tekdwn/Vauban/internal/store"
	"github.com/tekdwn/Vauban/pkg/protocol"
)

const (
	webhookHTTPTimeout    = 5 * time.Second
	maxConcurrentWebhooks = 8
)

type webhookCreateRequest struct {
	WebhookID  string     `json:"webhook_id,omitempty"`
	Name       string     `json:"name"`
	URL        string     `json:"url"`
	Secret     string     `json:"secret,omitempty"`
	HasSecret  bool       `json:"has_secret,omitempty"`
	Events     []string   `json:"events"`
	Enabled    *bool      `json:"enabled,omitempty"`
	LastStatus string     `json:"last_status,omitempty"`
	LastSentAt *time.Time `json:"last_sent_at,omitempty"`
	CreatedAt  time.Time  `json:"created_at,omitempty"`
}

type webhookDeliveryPayload struct {
	Event      string                           `json:"event"`
	Timestamp  time.Time                        `json:"timestamp"`
	Text       string                           `json:"text"`
	Content    string                           `json:"content"`
	WebhookID  string                           `json:"webhook_id,omitempty"`
	AgentID    string                           `json:"agent_id,omitempty"`
	TargetHost string                           `json:"target_host,omitempty"`
	TaskID     string                           `json:"task_id,omitempty"`
	JobID      string                           `json:"job_id,omitempty"`
	CampaignID string                           `json:"campaign_id,omitempty"`
	Detail     string                           `json:"detail,omitempty"`
	Finding    *protocol.SecurityFinding        `json:"finding,omitempty"`
	Campaign   *protocol.PurpleCampaign         `json:"campaign,omitempty"`
	Task       *protocol.SignedRemediationTask  `json:"task,omitempty"`
	TaskResult *protocol.RemediationTaskResult  `json:"task_result,omitempty"`
}

func (cp *ControlPlane) handleAdminListWebhooks(w http.ResponseWriter, r *http.Request) {
	webhooks, err := cp.store.ListAlertWebhooks(r.Context())
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to list alert webhooks")
		return
	}
	if webhooks == nil {
		webhooks = []protocol.AlertWebhook{}
	}
	for i := range webhooks {
		webhooks[i].Secret = ""
	}
	writeJSON(w, http.StatusOK, map[string]any{"webhooks": webhooks})
}

func (cp *ControlPlane) handleAdminCreateWebhook(w http.ResponseWriter, r *http.Request) {
	var req webhookCreateRequest
	if code, err := decodeJSON(w, r, &req); err != nil {
		writeJSONError(w, code, err.Error())
		return
	}

	now := cp.nowFn().UTC()
	webhookID := strings.TrimSpace(req.WebhookID)
	if webhookID == "" {
		var err error
		webhookID, err = generatePrefixedID("wh-")
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, "failed to generate webhook_id")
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

	wh := protocol.AlertWebhook{
		WebhookID: webhookID,
		Name:      strings.TrimSpace(req.Name),
		URL:       strings.TrimSpace(req.URL),
		Secret:    req.Secret,
		HasSecret: req.Secret != "",
		Events:    req.Events,
		Enabled:   enabled,
		CreatedAt: createdAt,
	}
	if err := wh.Validate(); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	if existing, err := cp.store.GetAlertWebhook(r.Context(), wh.WebhookID); err == nil && existing != nil {
		writeJSONError(w, http.StatusConflict, "webhook_id already exists")
		return
	} else if err != nil && !errors.Is(err, store.ErrNotFound) {
		writeJSONError(w, http.StatusInternalServerError, "failed to check webhook")
		return
	}

	if err := cp.store.UpsertAlertWebhook(r.Context(), wh); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to save alert webhook")
		return
	}

	// Never echo raw Secret back on API responses.
	wh.Secret = ""
	writeJSON(w, http.StatusCreated, wh)
}

func (cp *ControlPlane) handleAdminDeleteWebhook(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if !protocol.IsValidIdentifier(id) {
		writeJSONError(w, http.StatusBadRequest, "invalid webhook_id")
		return
	}
	if err := cp.store.DeleteAlertWebhook(r.Context(), id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeJSONError(w, http.StatusNotFound, "alert webhook not found")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, "failed to delete alert webhook")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"deleted":    true,
		"webhook_id": id,
	})
}

func (cp *ControlPlane) handleAdminTestWebhook(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if !protocol.IsValidIdentifier(id) {
		writeJSONError(w, http.StatusBadRequest, "invalid webhook_id")
		return
	}
	if r.ContentLength != 0 {
		var empty struct{}
		if code, err := decodeJSON(w, r, &empty); err != nil {
			writeJSONError(w, code, err.Error())
			return
		}
	}

	wh, err := cp.store.GetAlertWebhook(r.Context(), id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeJSONError(w, http.StatusNotFound, "alert webhook not found")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, "failed to load alert webhook")
		return
	}
	secret, err := cp.store.GetAlertWebhookSecret(r.Context(), id)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		writeJSONError(w, http.StatusInternalServerError, "failed to load alert webhook secret")
		return
	}

	now := cp.nowFn().UTC()
	msg := fmt.Sprintf("[Vauban] Test alert webhook delivery for %q (%s)", wh.Name, wh.WebhookID)
	payload := webhookDeliveryPayload{
		Event:     "test",
		Timestamp: now,
		Text:      msg,
		Content:   msg,
		WebhookID: wh.WebhookID,
		Detail:    "manual webhook connectivity test",
	}

	statusStr, ok := cp.deliverWebhook(r.Context(), wh.URL, secret, "test", payload)
	_ = cp.store.UpdateAlertWebhookStatus(r.Context(), wh.WebhookID, statusStr, cp.nowFn().UTC())

	writeJSON(w, http.StatusOK, map[string]any{
		"status": statusStr,
		"ok":     ok,
	})
}

func (cp *ControlPlane) dispatchFindingWebhook(event string, f protocol.SecurityFinding, now time.Time) {
	fCopy := f
	summary := fmt.Sprintf("[Vauban] %s: [%s] %s (%s:%d)", event, f.Severity, f.Title, f.TargetHost, f.Port)
	cp.dispatchWebhookEvent(event, webhookDeliveryPayload{
		Event:      event,
		Timestamp:  now,
		Text:       summary,
		Content:    summary,
		AgentID:    f.AgentID,
		TargetHost: f.TargetHost,
		JobID:      f.LastReportID,
		Detail:     f.Description,
		Finding:    &fCopy,
	})
}

func (cp *ControlPlane) dispatchRemediationWebhook(task protocol.SignedRemediationTask, res protocol.RemediationTaskResult, now time.Time) {
	tCopy := task
	rCopy := res
	summary := fmt.Sprintf("[Vauban] remediation_completed: %s on %s (%s)", task.Action, res.AgentID, res.Status)
	cp.dispatchWebhookEvent(protocol.WebhookEventRemediationCompleted, webhookDeliveryPayload{
		Event:      protocol.WebhookEventRemediationCompleted,
		Timestamp:  now,
		Text:       summary,
		Content:    summary,
		AgentID:    res.AgentID,
		TaskID:     res.TaskID,
		Detail:     res.Detail,
		Task:       &tCopy,
		TaskResult: &rCopy,
	})
}

func (cp *ControlPlane) dispatchCampaignWebhook(camp protocol.PurpleCampaign, now time.Time) {
	cCopy := camp
	summary := fmt.Sprintf("[Vauban] campaign_completed: %q (%s) on %s scored %d/100", camp.Name, camp.Template, camp.TargetHost, camp.Score)
	cp.dispatchWebhookEvent(protocol.WebhookEventCampaignCompleted, webhookDeliveryPayload{
		Event:      protocol.WebhookEventCampaignCompleted,
		Timestamp:  now,
		Text:       summary,
		Content:    summary,
		AgentID:    camp.AgentID,
		TargetHost: camp.TargetHost,
		JobID:      camp.JobID,
		CampaignID: camp.CampaignID,
		Detail:     fmt.Sprintf("score=%d", camp.Score),
		Campaign:   &cCopy,
	})
}

func (cp *ControlPlane) dispatchWebhookEvent(event string, payload webhookDeliveryPayload) {
	records, err := cp.store.ListEnabledWebhookRecords(context.Background())
	if err != nil || len(records) == 0 {
		return
	}

	for _, rec := range records {
		if !slices.Contains(rec.Webhook.Events, event) {
			continue
		}
		targetRec := rec
		p := payload
		p.WebhookID = targetRec.Webhook.WebhookID

		cp.spawnBackground(func(bgCtx context.Context) {
			select {
			case cp.webhookSem <- struct{}{}:
				defer func() { <-cp.webhookSem }()
			case <-bgCtx.Done():
				return
			}

			statusStr, _ := cp.deliverWebhook(bgCtx, targetRec.Webhook.URL, targetRec.Secret, event, p)
			_ = cp.store.UpdateAlertWebhookStatus(bgCtx, targetRec.Webhook.WebhookID, statusStr, cp.nowFn().UTC())
		})
	}
}

func (cp *ControlPlane) deliverWebhook(
	ctx context.Context,
	targetURL string,
	secret string,
	event string,
	payload webhookDeliveryPayload,
) (string, bool) {
	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return "marshal_error", false
	}

	reqCtx, cancel := context.WithTimeout(ctx, webhookHTTPTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, targetURL, bytes.NewReader(bodyBytes))
	if err != nil {
		return "invalid_request", false
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "Vauban-ControlPlane/1.0")
	req.Header.Set("X-Vauban-Event", event)
	if secret != "" {
		req.Header.Set("X-Vauban-Signature-256", computeWebhookHMACHeader(secret, bodyBytes))
	}

	resp, err := cp.webhookClient.Do(req)
	if err != nil {
		msg := err.Error()
		if len(msg) > 160 {
			msg = msg[:160]
		}
		return "error: " + msg, false
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()

	statusStr := fmt.Sprintf("%d %s", resp.StatusCode, http.StatusText(resp.StatusCode))
	return strings.TrimSpace(statusStr), resp.StatusCode >= 200 && resp.StatusCode < 300
}

func computeWebhookHMACHeader(secret string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}
