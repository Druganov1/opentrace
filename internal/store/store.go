// Package store persists captured flows and answers the read API's queries.
package store

import (
	"sort"
	"strings"
	"sync"

	"otrace/internal/model"
)

// Filter selects flows for a list query.
type Filter struct {
	Query   string `json:"q"`       // substring across url/host/method/process
	Method  string `json:"method"`  // exact, case-insensitive
	Host    string `json:"host"`    // substring
	Status  int    `json:"status"`  // exact
	Process string `json:"process"` // substring
	Skip    int    `json:"skip"`
	Limit   int    `json:"limit"`
}

// Stats summarises a session.
type Stats struct {
	Total         int            `json:"total"`
	ByStatusClass map[string]int `json:"byStatusClass"`
	ByMethod      map[string]int `json:"byMethod"`
	Hosts         int            `json:"hosts"`
	Bytes         int64          `json:"bytes"`
	WebSockets    int            `json:"websocketCount"`
	SSE           int            `json:"sseCount"`
	Tunnels       int            `json:"tunnelCount"`
	Errors        int            `json:"errorCount"`
	AvgDurationMs float64        `json:"averageDurationMs"`
}

// Store is the flow persistence interface.
type Store interface {
	Insert(f *model.Flow)
	Update(f *model.Flow)
	Get(id string) (*model.Flow, bool)
	List(f Filter) ([]*model.Flow, int)
	Clear()
	Stats() Stats
	Close() error
}

// Memory is an in-process store. It is the M0 default and the fallback when
// a persistent backend is unavailable.
type Memory struct {
	mu    sync.RWMutex
	order []*model.Flow
	byID  map[string]*model.Flow
}

// NewMemory returns an empty in-memory store.
func NewMemory() *Memory {
	return &Memory{byID: map[string]*model.Flow{}}
}

// Insert adds a flow.
func (m *Memory) Insert(f *model.Flow) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.order = append(m.order, f)
	m.byID[f.ID] = f
}

// Update is a no-op for the in-memory store because flows are stored by
// pointer and mutated in place.
func (m *Memory) Update(f *model.Flow) {}

// Get returns a flow by id.
func (m *Memory) Get(id string) (*model.Flow, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	f, ok := m.byID[id]
	return f, ok
}

// List returns matching flows (newest first) and the total match count.
func (m *Memory) List(f Filter) ([]*model.Flow, int) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var matched []*model.Flow
	for i := len(m.order) - 1; i >= 0; i-- {
		if match(f, m.order[i]) {
			matched = append(matched, m.order[i])
		}
	}
	total := len(matched)
	lo := f.Skip
	if lo > total {
		lo = total
	}
	hi := total
	if f.Limit > 0 && lo+f.Limit < hi {
		hi = lo + f.Limit
	}
	return matched[lo:hi], total
}

// Clear drops every flow.
func (m *Memory) Clear() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.order = nil
	m.byID = map[string]*model.Flow{}
}

// Stats computes session statistics.
func (m *Memory) Stats() Stats {
	m.mu.RLock()
	defer m.mu.RUnlock()
	st := Stats{ByStatusClass: map[string]int{}, ByMethod: map[string]int{}}
	hosts := map[string]struct{}{}
	var durSum int64
	var durN int64
	for _, f := range m.order {
		st.Total++
		st.Bytes += f.ReqBodySize + f.RespBodySize
		if f.Host != "" {
			hosts[f.Host] = struct{}{}
		}
		if f.Method != "" {
			st.ByMethod[f.Method]++
		}
		switch {
		case f.Status >= 500:
			st.ByStatusClass["5xx"]++
		case f.Status >= 400:
			st.ByStatusClass["4xx"]++
		case f.Status >= 300:
			st.ByStatusClass["3xx"]++
		case f.Status >= 200:
			st.ByStatusClass["2xx"]++
		case f.Status >= 100:
			st.ByStatusClass["1xx"]++
		default:
			st.ByStatusClass["-"]++
		}
		if f.IsWebSocket {
			st.WebSockets++
		}
		if f.IsSSE {
			st.SSE++
		}
		if f.IsTunnel {
			st.Tunnels++
		}
		if f.HasConnError {
			st.Errors++
		}
		if f.DurationMs > 0 {
			durSum += f.DurationMs
			durN++
		}
	}
	st.Hosts = len(hosts)
	if durN > 0 {
		st.AvgDurationMs = float64(durSum) / float64(durN)
	}
	return st
}

// Close implements Store.
func (m *Memory) Close() error { return nil }

func match(f Filter, fl *model.Flow) bool {
	if f.Method != "" && !strings.EqualFold(f.Method, fl.Method) {
		return false
	}
	if f.Host != "" && !containsFold(fl.Host, f.Host) {
		return false
	}
	if f.Process != "" && !containsFold(fl.ProcessName, f.Process) {
		return false
	}
	if f.Status != 0 && f.Status != fl.Status {
		return false
	}
	if f.Query != "" {
		q := strings.ToLower(f.Query)
		if !strings.Contains(strings.ToLower(fl.URL), q) &&
			!strings.Contains(strings.ToLower(fl.Host), q) &&
			!strings.Contains(strings.ToLower(fl.Method), q) &&
			!strings.Contains(strings.ToLower(fl.ProcessName), q) {
			return false
		}
	}
	return true
}

func containsFold(haystack, needle string) bool {
	return strings.Contains(strings.ToLower(haystack), strings.ToLower(needle))
}

// SortByStarted sorts flows oldest first (helper for exports).
func SortByStarted(flows []*model.Flow) {
	sort.SliceStable(flows, func(i, j int) bool {
		return flows[i].StartedAt.Before(flows[j].StartedAt)
	})
}
