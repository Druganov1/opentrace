// Package api exposes the engine over a loopback HTTP API plus a live SSE
// stream. It is the stable surface that the web UI, the Python adapter and the
// Node adapter all speak.
package api

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io/fs"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"otrace/internal/engine"
	"otrace/internal/model"
	"otrace/internal/rules"
	"otrace/internal/store"
	"otrace/web"
)

// Server wraps the engine with HTTP handlers.
type Server struct {
	eng   *engine.Engine
	descr func() string
}

// New builds a Server.
func New(eng *engine.Engine, describe func() string) *Server {
	return &Server{eng: eng, descr: describe}
}

// Handler returns the configured mux.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /api/status", s.status)
	mux.HandleFunc("POST /api/capture", s.capture)
	mux.HandleFunc("POST /api/clear", s.clear)

	mux.HandleFunc("GET /api/flows", s.listFlows)
	mux.HandleFunc("GET /api/flows/{id}", s.getFlow)
	mux.HandleFunc("GET /api/flows/{id}/body", s.getBody)
	mux.HandleFunc("GET /api/flows/{id}/messages", s.getMessages)
	mux.HandleFunc("GET /api/flows/{id}/curl", s.curl)

	mux.HandleFunc("GET /api/stats", s.stats)
	mux.HandleFunc("GET /api/endpoints", s.endpoints)

	mux.HandleFunc("GET /api/rules", s.getRules)
	mux.HandleFunc("POST /api/rules/filter", s.addFilter)
	mux.HandleFunc("POST /api/rules/modifier", s.addModifier)
	mux.HandleFunc("DELETE /api/rules/{id}", s.delRule)
	mux.HandleFunc("POST /api/rules/clear", s.clearRules)

	mux.HandleFunc("GET /api/ca/cert", s.caCert)
	mux.HandleFunc("GET /api/export/har", s.har)

	mux.HandleFunc("POST /api/hooks/attach", s.hookAttach)
	mux.HandleFunc("POST /api/hooks/detach", s.hookDetach)
	mux.HandleFunc("POST /api/hooks/{id}", s.hookResolve)

	mux.HandleFunc("GET /api/events", s.events)

	sub, _ := fs.Sub(webui.FS, ".")
	mux.Handle("/", http.FileServer(http.FS(sub)))
	return mux
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

func (s *Server) status(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]any{
		"capturing":     s.eng.Capturing(),
		"capture":       s.descr(),
		"uptimeSeconds": int(s.eng.Uptime().Seconds()),
		"hookConsumers": s.eng.HookCount(),
		"caFingerprint": s.eng.CA().Cert().Subject.String(),
	})
}

func (s *Server) capture(w http.ResponseWriter, r *http.Request) {
	var body struct {
		On bool `json:"on"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	s.eng.SetCapturing(body.On)
	writeJSON(w, 200, map[string]bool{"capturing": body.On})
}

func (s *Server) clear(w http.ResponseWriter, r *http.Request) {
	s.eng.Store().Clear()
	writeJSON(w, 200, map[string]bool{"cleared": true})
}

func (s *Server) listFlows(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	f := store.Filter{
		Query:   q.Get("q"),
		Method:  q.Get("method"),
		Host:    q.Get("host"),
		Process: q.Get("process"),
		Skip:    atoi(q.Get("skip")),
		Limit:   atoi(q.Get("limit")),
	}
	f.Status = atoi(q.Get("status"))
	if f.Limit == 0 {
		f.Limit = 500
	}
	items, total := s.eng.Store().List(f)
	writeJSON(w, 200, map[string]any{"total": total, "count": len(items), "items": items})
}

func (s *Server) getFlow(w http.ResponseWriter, r *http.Request) {
	f, ok := s.eng.Store().Get(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "flow not found")
		return
	}
	writeJSON(w, 200, f)
}

func (s *Server) getBody(w http.ResponseWriter, r *http.Request) {
	f, ok := s.eng.Store().Get(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "flow not found")
		return
	}
	side := r.URL.Query().Get("side")
	var body []byte
	if side == "request" {
		body = f.RequestBody
	} else {
		body = f.ResponseBody
	}
	if body == nil {
		body = []byte{}
	}
	w.Header().Set("Content-Type", f.ContentType)
	if w.Header().Get("Content-Type") == "" {
		w.Header().Set("Content-Type", "application/octet-stream")
	}
	w.Header().Set("X-Otrace-Side", side)
	w.Header().Set("X-Otrace-Truncated", strconv.FormatBool(f.RespTruncated))
	w.WriteHeader(200)
	_, _ = w.Write(body)
}

func (s *Server) curl(w http.ResponseWriter, r *http.Request) {
	f, ok := s.eng.Store().Get(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "flow not found")
		return
	}
	writeJSON(w, 200, map[string]string{"curl": toCurl(f)})
}

// getMessages returns the WebSocket/SSE message log for a flow.
func (s *Server) getMessages(w http.ResponseWriter, r *http.Request) {
	f, ok := s.eng.Store().Get(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "flow not found")
		return
	}
	type message struct {
		Direction string    `json:"direction"`
		Opcode    string    `json:"opcode"`
		Time      time.Time `json:"time"`
		Size      int       `json:"size"`
		Text      string    `json:"text,omitempty"`
		Base64    string    `json:"base64,omitempty"`
	}
	out := make([]message, 0, len(f.Messages))
	for _, m := range f.Messages {
		e := message{Direction: m.Direction, Opcode: m.Opcode, Time: m.Time, Size: m.Size}
		if utf8.Valid(m.Payload) && !bytes.ContainsRune(m.Payload, 0) {
			e.Text = string(m.Payload)
		} else {
			e.Base64 = base64.StdEncoding.EncodeToString(m.Payload)
		}
		out = append(out, e)
	}
	writeJSON(w, 200, map[string]any{
		"count":    f.MessageCount,
		"retained": len(out),
		"messages": out,
	})
}

func (s *Server) stats(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.eng.Store().Stats())
}

func (s *Server) endpoints(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.eng.Endpoints())
}

func (s *Server) getRules(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]any{
		"filters":   s.eng.Rules().Filters(),
		"modifiers": s.eng.Rules().Modifiers(),
	})
}

func (s *Server) addFilter(w http.ResponseWriter, r *http.Request) {
	var f rules.Filter
	if err := json.NewDecoder(r.Body).Decode(&f); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	s.eng.Rules().AddFilter(f)
	writeJSON(w, 200, s.eng.Rules().Filters())
}

func (s *Server) addModifier(w http.ResponseWriter, r *http.Request) {
	var m rules.Modifier
	if err := json.NewDecoder(r.Body).Decode(&m); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	s.eng.Rules().AddModifier(m)
	writeJSON(w, 200, s.eng.Rules().Modifiers())
}

func (s *Server) delRule(w http.ResponseWriter, r *http.Request) {
	s.eng.Rules().Remove(r.PathValue("id"))
	writeJSON(w, 200, map[string]bool{"removed": true})
}

func (s *Server) clearRules(w http.ResponseWriter, r *http.Request) {
	s.eng.Rules().Clear()
	writeJSON(w, 200, map[string]bool{"cleared": true})
}

func (s *Server) caCert(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/x-pem-file")
	w.Header().Set("Content-Disposition", "attachment; filename=otrace-ca.crt")
	_, _ = w.Write(s.eng.CA().CertPEM())
}

func (s *Server) hookAttach(w http.ResponseWriter, r *http.Request) {
	s.eng.AttachHookConsumer()
	writeJSON(w, 200, map[string]int{"consumers": s.eng.HookCount()})
}

func (s *Server) hookDetach(w http.ResponseWriter, r *http.Request) {
	s.eng.DetachHookConsumer()
	writeJSON(w, 200, map[string]int{"consumers": s.eng.HookCount()})
}

func (s *Server) hookResolve(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var d engine.Decision
	if err := json.NewDecoder(r.Body).Decode(&d); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if d.Action == "" {
		d.Action = engine.ActionForward
	}
	ok := s.eng.ResolveHook(id, d)
	writeJSON(w, 200, map[string]bool{"resolved": ok})
}

func (s *Server) events(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeErr(w, 500, "streaming unsupported")
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(200)
	flusher.Flush()

	id, ch := s.eng.Subscribe()
	defer s.eng.Unsubscribe(id)

	keepalive := time.NewTicker(20 * time.Second)
	defer keepalive.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case ev, ok := <-ch:
			if !ok {
				return
			}
			data, err := json.Marshal(ev)
			if err != nil {
				continue
			}
			fmt.Fprintf(w, "event: %s\ndata: %s\n\n", ev.Type, data)
			flusher.Flush()
		case <-keepalive.C:
			fmt.Fprint(w, ": keepalive\n\n")
			flusher.Flush()
		}
	}
}

func atoi(s string) int {
	n, _ := strconv.Atoi(strings.TrimSpace(s))
	return n
}

func toCurl(f *model.Flow) string {
	url := f.URL
	if !strings.Contains(url, "://") {
		url = f.Scheme + "://" + f.Host + f.Path
		if f.Query != "" {
			url += "?" + f.Query
		}
	}
	var b strings.Builder
	b.WriteString("curl -X " + f.Method + " '" + url + "'")
	skip := map[string]bool{"content-length": true, "host": true}
	for _, h := range f.RequestHeaders {
		if skip[strings.ToLower(h.Name)] {
			continue
		}
		b.WriteString(" \\\n  -H '" + escapeSingle(h.Name+": "+h.Value) + "'")
	}
	if len(f.RequestBody) > 0 {
		b.WriteString(" \\\n  --data-raw '" + escapeSingle(string(f.RequestBody)) + "'")
	}
	return b.String()
}

func escapeSingle(s string) string {
	return strings.ReplaceAll(s, "'", `'\''`)
}
