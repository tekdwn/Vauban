package server

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/tekdwn/Vauban/pkg/protocol"
)

// ControlPlaneEvent type constants emitted on GET /api/v1/admin/events.
const (
	EventHeartbeat         = "heartbeat"
	EventInventoryUpdated  = "inventory_updated"
	EventJobEnqueued       = "job_enqueued"
	EventReportReceived    = "report_received"
	EventFindingOpened     = "finding_opened"
	EventFindingResolved   = "finding_resolved"
	EventTaskDispatched    = "task_dispatched"
	EventTaskCompleted     = "task_completed"
	EventCampaignStarted   = "campaign_started"
	EventCampaignCompleted = "campaign_completed"
	EventScheduleTriggered = "schedule_triggered"
	EventAgentEnrolled     = "agent_enrolled"

	defaultSSEKeepaliveInterval = 20 * time.Second
	sseSubscriberBufferSize     = 64
)

type eventBroker struct {
	mu   sync.RWMutex
	subs map[chan protocol.ControlPlaneEvent]struct{}
}

func newEventBroker() *eventBroker {
	return &eventBroker{
		subs: make(map[chan protocol.ControlPlaneEvent]struct{}),
	}
}

func (b *eventBroker) subscribe() (<-chan protocol.ControlPlaneEvent, func()) {
	ch := make(chan protocol.ControlPlaneEvent, sseSubscriberBufferSize)
	b.mu.Lock()
	b.subs[ch] = struct{}{}
	b.mu.Unlock()

	var once sync.Once
	unsub := func() {
		once.Do(func() {
			b.mu.Lock()
			delete(b.subs, ch)
			b.mu.Unlock()
		})
	}
	return ch, unsub
}

func (b *eventBroker) publish(ev protocol.ControlPlaneEvent) {
	b.mu.RLock()
	defer b.mu.RUnlock()

	for ch := range b.subs {
		select {
		case ch <- ev:
		default:
			// Slow SSE clients must never stall control-plane handlers.
		}
	}
}

func (cp *ControlPlane) publishEvent(ev protocol.ControlPlaneEvent) {
	if cp.broker == nil {
		return
	}
	if ev.Timestamp.IsZero() {
		ev.Timestamp = cp.nowFn().UTC()
	}
	cp.broker.publish(ev)
}

func (cp *ControlPlane) handleAdminEvents(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeJSONError(w, http.StatusInternalServerError, "streaming unsupported")
		return
	}

	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Time{})

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")

	ch, unsub := cp.broker.subscribe()
	defer unsub()

	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, ": connected\n\n")
	flusher.Flush()

	keepalive := cp.sseKeepalive
	if keepalive <= 0 {
		keepalive = defaultSSEKeepaliveInterval
	}
	ticker := time.NewTicker(keepalive)
	defer ticker.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case <-cp.shutdownCh:
			return
		case <-ticker.C:
			_ = rc.SetWriteDeadline(time.Now().Add(15 * time.Second))
			if _, err := io.WriteString(w, ": keepalive\n\n"); err != nil {
				return
			}
			flusher.Flush()
			_ = rc.SetWriteDeadline(time.Time{})
		case ev := <-ch:
			raw, err := json.Marshal(ev)
			if err != nil {
				continue
			}
			_ = rc.SetWriteDeadline(time.Now().Add(15 * time.Second))
			if _, err := fmt.Fprintf(w, "event: vauban\ndata: %s\n\n", raw); err != nil {
				return
			}
			flusher.Flush()
			_ = rc.SetWriteDeadline(time.Time{})
		}
	}
}
