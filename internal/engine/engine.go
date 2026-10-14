// Package engine is the heart of OpenTrace. It receives flows from a capture
// backend, assigns identifiers, applies rules and addon hooks, records them
// and streams events to subscribers.
package engine

import (
	"encoding/base64"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"otrace/internal/ca"
	"otrace/internal/model"
	"otrace/internal/rules"
	"otrace/internal/store"
)

// Event is a message on the live stream.
type Event struct {
	Type string      `json:"type"`
	Time time.Time   `json:"time"`
	Flow *model.Flow `json:"flow,omitempty"`
	Hook *Hook       `json:"hook,omitempty"`
}

// Event type names.
const (
	EvFlowStart    = "flow.start"
	EvFlowComplete = "flow.complete"
	EvFlowError    = "flow.error"
	EvHookRequest  = "hook.request"
	EvHookResponse = "hook.response"
	EvStatus       = "capture.status"
)

// Action tells the capture layer what to do with a flow after a decision.
type Action string

const (
	ActionForward Action = "forward"
	ActionDrop    Action = "drop"
	ActionRespond Action = "respond"
)

// Hook is a pending interception point handed to an addon.
type Hook struct {
	ID      string        `json:"id"`
	Stage   string        `json:"stage"` // request | response
	FlowID  string        `json:"flowId"`
	Method  string        `json:"method"`
	URL     string        `json:"url"`
	Status  int           `json:"status,omitempty"`
	Headers model.Headers `json:"headers"`
	Body    string        `json:"body,omitempty"` // base64 of raw body
}

// Decision is an addon's answer to a Hook.
type Decision struct {
	Action  Action        `json:"action"`
	Headers model.Headers `json:"headers,omitempty"`
	Body    string        `json:"body,omitempty"` // base64; empty means keep
	Status  int           `json:"status,omitempty"`
}

// Engine ties together storage, rules, hooks and events.
type Engine struct {
	store store.Store
	rules *rules.Set
	ca    *ca.CA

	broker *broker
	hooks  *hookRegistry

	seq       atomic.Int64
	clientSeq atomic.Int64
	serverSeq atomic.Int64
	capturing atomic.Bool

	startedAt time.Time
}

// New builds an engine.
func (e *Engine) Init(st store.Store, rs *rules.Set, authority *ca.CA, capturing bool) {
	e.store = st
	e.rules = rs
	e.ca = authority
	e.broker = newBroker()
	e.hooks = newHookRegistry()
	e.hooks.publish = e.Publish
	e.startedAt = time.Now()
	e.capturing.Store(capturing)
}

// Store exposes the backing store.
func (e *Engine) Store() store.Store { return e.store }

// Rules exposes the rule set.
func (e *Engine) Rules() *rules.Set { return e.rules }

// CA exposes the certificate authority.
func (e *Engine) CA() *ca.CA { return e.ca }

// Capturing reports whether capture is active.
func (e *Engine) Capturing() bool { return e.capturing.Load() }

// SetCapturing toggles capture.
func (e *Engine) SetCapturing(on bool) {
	e.capturing.Store(on)
	e.Publish(Event{Type: EvStatus})
}

// Subscribe registers an event subscriber.
func (e *Engine) Subscribe() (int, <-chan Event) { return e.broker.subscribe() }

// Unsubscribe removes a subscriber.
func (e *Engine) Unsubscribe(id int) { e.broker.unsubscribe(id) }

// Publish sends an event to every subscriber.
func (e *Engine) Publish(ev Event) {
	if ev.Time.IsZero() {
		ev.Time = time.Now()
	}
	e.broker.publish(ev)
}

// Begin registers a new flow, assigning identifiers.
func (e *Engine) Begin(f *model.Flow) {
	if f.ID == "" {
		f.ID = "f" + itoa(e.seq.Add(1))
	}
	if f.StartedAt.IsZero() {
		f.StartedAt = time.Now()
	}
	f.ClientID = e.clientSeq.Add(1)
	f.ServerID = e.serverSeq.Add(1)
	e.store.Insert(f)
	e.Publish(Event{Type: EvFlowStart, Flow: f})
}

// HookEnabled reports whether any addon is intercepting.
func (e *Engine) HookEnabled() bool { return e.hooks.enabled() }

// DecideRequest applies request rules and, if an addon is attached, blocks for
// its decision. The flow is mutated in place.
func (e *Engine) DecideRequest(f *model.Flow) (Action, *SyntheticResponse) {
	e.rules.ApplyRequest(f)
	if !e.capturing.Load() {
		return ActionForward, nil
	}
	d, ok := e.hooks.decide(EvHookRequest, "request", f)
	if !ok {
		return ActionForward, nil
	}
	return e.applyDecision(f, d, true)
}

// DecideResponse applies response rules and, if an addon is attached, blocks
// for its decision.
func (e *Engine) DecideResponse(f *model.Flow) (Action, *SyntheticResponse) {
	e.rules.ApplyResponse(f)
	if !e.capturing.Load() {
		return ActionForward, nil
	}
	d, ok := e.hooks.decide(EvHookResponse, "response", f)
	if !ok {
		return ActionForward, nil
	}
	return e.applyDecision(f, d, false)
}

// SyntheticResponse is returned when an addon answers without forwarding.
type SyntheticResponse struct {
	Status  int
	Headers model.Headers
	Body    []byte
}

func (e *Engine) applyDecision(f *model.Flow, d Decision, req bool) (Action, *SyntheticResponse) {
	switch d.Action {
	case ActionDrop:
		return ActionDrop, nil
	case ActionRespond:
		body, _ := base64.StdEncoding.DecodeString(d.Body)
		status := d.Status
		if status == 0 {
			status = 200
		}
		return ActionRespond, &SyntheticResponse{Status: status, Headers: d.Headers, Body: body}
	}
	// forward, possibly modified
	if len(d.Headers) > 0 {
		if req {
			f.RequestHeaders = d.Headers
		} else {
			f.ResponseHeaders = d.Headers
		}
	}
	if d.Body != "" {
		body, _ := base64.StdEncoding.DecodeString(d.Body)
		if req {
			f.RequestBody = body
			f.ReqBodySize = int64(len(body))
		} else {
			f.ResponseBody = body
			f.RespBodySize = int64(len(body))
		}
	}
	if !req && d.Status > 0 {
		f.Status = d.Status
	}
	return ActionForward, nil
}

// Finish records completion of a flow and publishes the event.
func (e *Engine) Finish(f *model.Flow) {
	f.ApplyStatusFlags()
	if f.DurationMs == 0 {
		f.DurationMs = time.Since(f.StartedAt).Milliseconds()
	}
	if f.Outcome == "" {
		f.Outcome = model.OutcomeComplete
	}
	e.store.Update(f)
	e.Publish(Event{Type: EvFlowComplete, Flow: f})
}

// Fail marks a flow as failed.
func (e *Engine) Fail(f *model.Flow, err error) {
	f.HasConnError = true
	f.Outcome = model.OutcomeError
	if err != nil {
		f.Error = err.Error()
	}
	f.DurationMs = time.Since(f.StartedAt).Milliseconds()
	e.store.Update(f)
	e.Publish(Event{Type: EvFlowError, Flow: f})
}

// ResolveHook answers a pending hook by id.
func (e *Engine) ResolveHook(id string, d Decision) bool { return e.hooks.resolve(id, d) }

// HookCount reports the number of attached hook consumers.
func (e *Engine) HookCount() int { return e.hooks.count() }

// AttachHookConsumer marks that an addon wants interception.
func (e *Engine) AttachHookConsumer() {
	e.hooks.attach()
	e.Publish(Event{Type: EvStatus})
}

// DetachHookConsumer removes one interception consumer.
func (e *Engine) DetachHookConsumer() {
	e.hooks.detach()
	e.Publish(Event{Type: EvStatus})
}

// Uptime returns how long the engine has been running.
func (e *Engine) Uptime() time.Duration { return time.Since(e.startedAt) }

// ---- broker ----

type broker struct {
	mu   sync.Mutex
	subs map[int]chan Event
	next int
}

func newBroker() *broker { return &broker{subs: map[int]chan Event{}} }

func (b *broker) subscribe() (int, <-chan Event) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.next++
	id := b.next
	ch := make(chan Event, 512)
	b.subs[id] = ch
	return id, ch
}

func (b *broker) unsubscribe(id int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if ch, ok := b.subs[id]; ok {
		delete(b.subs, id)
		close(ch)
	}
}

func (b *broker) publish(ev Event) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, ch := range b.subs {
		select {
		case ch <- ev:
		default: // slow consumer: drop rather than block capture
		}
	}
}

// ---- hooks ----

type hookRegistry struct {
	mu        sync.Mutex
	consumers int
	pending   map[string]chan Decision
	seq       atomic.Int64
	timeout   time.Duration
	publish   func(Event)
}

func newHookRegistry() *hookRegistry {
	return &hookRegistry{pending: map[string]chan Decision{}, timeout: 15 * time.Second}
}

func (h *hookRegistry) attach() {
	h.mu.Lock()
	h.consumers++
	h.mu.Unlock()
}

func (h *hookRegistry) detach() {
	h.mu.Lock()
	if h.consumers > 0 {
		h.consumers--
	}
	h.mu.Unlock()
}

func (h *hookRegistry) count() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.consumers
}

func (h *hookRegistry) enabled() bool { return h.count() > 0 }

func (h *hookRegistry) resolve(id string, d Decision) bool {
	h.mu.Lock()
	ch, ok := h.pending[id]
	if ok {
		delete(h.pending, id)
	}
	h.mu.Unlock()
	if !ok {
		return false
	}
	select {
	case ch <- d:
	default:
	}
	return true
}

// decide publishes a hook and waits for a decision, the engine's caller
// providing the publish function indirectly through the package-level engine.
func (h *hookRegistry) decide(kind, stage string, f *model.Flow) (Decision, bool) {
	if !h.enabled() {
		return Decision{}, false
	}
	h.mu.Lock()
	h.seq.Add(1)
	id := "h" + itoa(h.seq.Load())
	ch := make(chan Decision, 1)
	h.pending[id] = ch
	h.mu.Unlock()

	// The engine publishes through its own broker, set at Init time.
	if h.publish != nil {
		h.publish(Event{Type: kind, Hook: &Hook{
			ID:      id,
			Stage:   stage,
			FlowID:  f.ID,
			Method:  f.Method,
			URL:     f.URL,
			Status:  f.Status,
			Headers: headersFor(f, stage),
			Body:    base64.StdEncoding.EncodeToString(bodyFor(f, stage)),
		}})
	}

	timer := time.NewTimer(h.timeout)
	defer timer.Stop()
	select {
	case d := <-ch:
		return d, true
	case <-timer.C:
		h.mu.Lock()
		delete(h.pending, id)
		h.mu.Unlock()
		return Decision{}, false
	}
}

func headersFor(f *model.Flow, stage string) model.Headers {
	if stage == "request" {
		return f.RequestHeaders
	}
	return f.ResponseHeaders
}

func bodyFor(f *model.Flow, stage string) []byte {
	if stage == "request" {
		return f.RequestBody
	}
	return f.ResponseBody
}

func itoa(n int64) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

// Endpoint groups flows by host + method + path template.
type Endpoint struct {
	Host            string  `json:"host"`
	Method          string  `json:"method"`
	PathTemplate    string  `json:"pathTemplate"`
	Count           int     `json:"count"`
	AverageDuration float64 `json:"averageDurationMs"`
	ErrorCount      int     `json:"errorCount"`
}

// Endpoints aggregates the store into endpoint groups.
func (e *Engine) Endpoints() []Endpoint {
	flows, _ := e.store.List(store.Filter{Limit: 1 << 30})
	type key struct{ host, method, tmpl string }
	idx := map[key]*Endpoint{}
	var order []*Endpoint
	for _, f := range flows {
		tmpl := pathTemplate(f.Path)
		k := key{f.Host, f.Method, tmpl}
		ep, ok := idx[k]
		if !ok {
			ep = &Endpoint{Host: f.Host, Method: f.Method, PathTemplate: tmpl}
			idx[k] = ep
			order = append(order, ep)
		}
		ep.Count++
		ep.AverageDuration += float64(f.DurationMs)
		if f.HasHTTPError {
			ep.ErrorCount++
		}
	}
	for _, ep := range order {
		if ep.Count > 0 {
			ep.AverageDuration /= float64(ep.Count)
		}
	}
	// most used first
	for i := 0; i < len(order); i++ {
		for j := i + 1; j < len(order); j++ {
			if order[j].Count > order[i].Count {
				order[i], order[j] = order[j], order[i]
			}
		}
	}
	out := make([]Endpoint, len(order))
	for i, ep := range order {
		out[i] = *ep
	}
	return out
}

// pathTemplate replaces numeric and UUID segments with placeholders.
func pathTemplate(p string) string {
	if p == "" {
		return "/"
	}
	parts := strings.Split(p, "/")
	for i, s := range parts {
		if s == "" {
			continue
		}
		if isNumeric(s) {
			parts[i] = "{id}"
		} else if isUUID(s) {
			parts[i] = "{uuid}"
		}
	}
	return strings.Join(parts, "/")
}

func isNumeric(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func isUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if c != '-' {
				return false
			}
			continue
		}
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}
