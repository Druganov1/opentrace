// Package rules holds the filter (drop) and modifier (rewrite) rule set that
// the engine applies to every flow. It is intentionally simple in M0 and is
// the seed of the rule-profile catalog from the original product.
package rules

import (
	"strings"
	"sync"

	"otrace/internal/model"
)

// Filter decides whether a flow is captured. Action "exclude" drops matching
// flows; "include" keeps only matching flows when at least one include exists.
type Filter struct {
	ID      string `json:"id"`
	Enabled bool   `json:"enabled"`
	Action  string `json:"action"` // exclude | include
	Field   string `json:"field"`  // host | url | method | status | process
	Pattern string `json:"pattern"`
}

// Modifier rewrites a request or response.
type Modifier struct {
	ID         string            `json:"id"`
	Enabled    bool              `json:"enabled"`
	Stage      string            `json:"stage"` // request | response
	SetHeaders map[string]string `json:"setHeaders,omitempty"`
	DelHeaders []string          `json:"delHeaders,omitempty"`
	BodyFind   string            `json:"bodyFind,omitempty"`
	BodyRepl   string            `json:"bodyReplace,omitempty"`
	Status     int               `json:"status,omitempty"`
}

// Set is the thread-safe rule collection.
type Set struct {
	mu        sync.RWMutex
	filters   []Filter
	modifiers []Modifier
}

// New returns an empty rule set.
func New() *Set { return &Set{} }

// Filters returns a copy of the current filters.
func (s *Set) Filters() []Filter {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return append([]Filter(nil), s.filters...)
}

// Modifiers returns a copy of the current modifiers.
func (s *Set) Modifiers() []Modifier {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return append([]Modifier(nil), s.modifiers...)
}

// AddFilter appends a filter.
func (s *Set) AddFilter(f Filter) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if f.Action == "" {
		f.Action = "exclude"
	}
	if f.Field == "" {
		f.Field = "host"
	}
	s.filters = append(s.filters, f)
}

// AddModifier appends a modifier.
func (s *Set) AddModifier(m Modifier) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if m.Stage == "" {
		m.Stage = "request"
	}
	s.modifiers = append(s.modifiers, m)
}

// Clear removes every rule.
func (s *Set) Clear() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.filters = nil
	s.modifiers = nil
}

// Remove deletes a filter or modifier by id.
func (s *Set) Remove(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.filters = filterOut(s.filters, id)
	s.modifiers = filterOutMod(s.modifiers, id)
}

// Captured reports whether the flow passes the filter set.
func (s *Set) Captured(f *model.Flow) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	hasInclude := false
	includeMatch := false
	for _, fr := range s.filters {
		if !fr.Enabled || !filterMatches(fr, f) {
			continue
		}
		switch fr.Action {
		case "include":
			hasInclude = true
			includeMatch = true
		case "exclude":
			return false
		}
	}
	if hasInclude {
		return includeMatch
	}
	return true
}

// ApplyRequest applies request-stage modifiers in place.
func (s *Set) ApplyRequest(f *model.Flow) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, m := range s.modifiers {
		if m.Enabled && m.Stage == "request" {
			apply(m, f, true)
		}
	}
}

// ApplyResponse applies response-stage modifiers in place.
func (s *Set) ApplyResponse(f *model.Flow) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, m := range s.modifiers {
		if m.Enabled && m.Stage == "response" {
			apply(m, f, false)
		}
	}
}

func apply(m Modifier, f *model.Flow, req bool) {
	hs := &f.RequestHeaders
	if !req {
		hs = &f.ResponseHeaders
	}
	for k, v := range m.SetHeaders {
		hs.Set(k, v)
	}
	for _, k := range m.DelHeaders {
		hs.Del(k)
	}
	if m.BodyFind != "" {
		body := &f.RequestBody
		if !req {
			body = &f.ResponseBody
		}
		*body = []byte(strings.ReplaceAll(string(*body), m.BodyFind, m.BodyRepl))
		if req {
			f.ReqBodySize = int64(len(*body))
		} else {
			f.RespBodySize = int64(len(*body))
		}
	}
	if !req && m.Status > 0 {
		f.Status = m.Status
	}
}

func filterMatches(fr Filter, f *model.Flow) bool {
	var v string
	switch fr.Field {
	case "host":
		v = f.Host
	case "url":
		v = f.URL
	case "method":
		v = f.Method
	case "status":
		v = itoa(f.Status)
	case "process":
		v = f.ProcessName
	}
	if v == "" {
		return false
	}
	return strings.Contains(strings.ToLower(v), strings.ToLower(fr.Pattern))
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var b [12]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		b[i] = '-'
	}
	return string(b[i:])
}

func filterOut(in []Filter, id string) []Filter {
	out := in[:0]
	for _, f := range in {
		if f.ID != id {
			out = append(out, f)
		}
	}
	return out
}

func filterOutMod(in []Modifier, id string) []Modifier {
	out := in[:0]
	for _, m := range in {
		if m.ID != id {
			out = append(out, m)
		}
	}
	return out
}
